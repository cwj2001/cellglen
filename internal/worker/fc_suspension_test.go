package worker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestvolume"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// fcSuspensionDriver models only the VMM state machine; every other effect is
// unexpected so a test fails loudly if suspension reaches it.
type fcSuspensionDriver struct {
	fcAbsentDriver
	run         fcRun
	state       string
	pauses      int
	pauseErr    error
	beforePause func()
	stateCalls  int
}

func (d *fcSuspensionDriver) Alive(string) (fcRun, bool, error) { return d.run, true, nil }
func (d *fcSuspensionDriver) State(context.Context, string) (string, error) {
	d.stateCalls++
	return d.state, nil
}
func (d *fcSuspensionDriver) Pause(context.Context, string) error {
	if d.beforePause != nil {
		d.beforePause()
	}
	d.pauses++
	d.state = "Paused" // the mutation lands even when its ACK is lost
	return d.pauseErr
}

func (d *fcSuspensionDriver) Resume(context.Context, string) error {
	d.state = "Running"
	return nil
}

func fcSuspensionFixture(t *testing.T) (*Firecracker, *fcSuspensionDriver, core.Instance, *int) {
	t.Helper()
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "worker-private"), 0700); err != nil {
		t.Fatal(err)
	}
	n := openNumeric(t, filepath.Join(t.TempDir(), "resources"), Guaranteed, 8<<30, numericReader())
	i := core.Instance{ID: "fc-suspend", StorageMode: "none", TemplateID: "qualified", AccessToken: strings.Repeat("a", 64), CPUCount: 1, MemoryMB: 512, DiskSizeMB: 512, Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}, CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Owner: core.ExecutionOwner{NodeID: "node-one", Incarnation: "incarnation-one", Generation: 1}}
	claim, err := n.Acquire(context.Background(), i.ID, home, 1000, 512<<20)
	if err != nil {
		t.Fatal(err)
	}
	finishResource(t, claim, true, true)
	counter, err := readProcessCounters(uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	// The test process stands in for the live accepted VMM run.
	if _, err = n.db.Exec("UPDATE resident SET pid=?,start_ticks=?,uid=?,exe_dev=1,exe_ino=2 WHERE sid=?", os.Getpid(), counter.start, os.Getuid(), i.ID); err != nil {
		t.Fatal(err)
	}
	freezes := new(int)
	driver := &fcSuspensionDriver{run: fcRun{PID: os.Getpid(), StartTicks: counter.start}, state: "Running"}
	w := &Worker{resources: n, config: Config{Home: home, CPUCount: 1, MemoryMB: 512, DiskSizeMB: 512, OperationTimeoutSeconds: 2}}
	w.client = &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost || r.URL.Path != "/freeze" || r.URL.Host != testSlotOneEnvd {
			t.Errorf("unexpected guest effect during pause: %s %s", r.Method, r.URL)
			return nil, errors.New("unexpected guest effect")
		}
		*freezes++
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"frozen":2,"failed":0,"notFrozen":0,"unobservable":0,"requested":2,"mode":"legacy"}`))}, nil
	})}
	f := newTestPeerEngine(w, i.ID)
	f.driver = driver
	return f, driver, i, freezes
}

type fcAbsenceStatusDriver struct {
	fcAbsentDriver
	status func(context.Context, string) (firecracker.Status, error)
}

func (d *fcAbsenceStatusDriver) Status(ctx context.Context, id string) (firecracker.Status, error) {
	return d.status(ctx, id)
}

func (*fcAbsenceStatusDriver) KillSlot(context.Context, string, int) error {
	return errors.New("unexpected KillSlot")
}

func (*fcAbsenceStatusDriver) KillUFFDRun(context.Context, string, int, firecracker.RunIdentity) error {
	return errors.New("unexpected KillUFFDRun")
}

func (*fcAbsenceStatusDriver) ListEntries(context.Context) ([]firecracker.ListEntry, error) {
	return nil, errors.New("unexpected ListEntries")
}

func newAbsenceEngine(t *testing.T, driver fcDriver) (*Firecracker, *NodeResources) {
	t.Helper()
	n, _ := openStateReserveResources(t)
	return &Firecracker{w: &Worker{resources: n, config: Config{Home: t.TempDir()}}, driver: driver}, n
}

func TestFirecrackerProveInstanceAbsent(t *testing.T) {
	const sid = "absent"
	for _, tc := range []struct {
		name  string
		alive bool
		err   error
	}{
		{name: "missing ledger record and dead VM"},
		{name: "helper reports live VM", alive: true},
		{name: "helper status error", err: errors.New("native status unavailable")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			driver := &fcAbsenceStatusDriver{status: func(_ context.Context, id string) (firecracker.Status, error) {
				if id != sid {
					t.Fatalf("queried status for %q, want %q", id, sid)
				}
				return firecracker.Status{Alive: tc.alive}, tc.err
			}}
			f, _ := newAbsenceEngine(t, driver)
			err := f.ProveInstanceAbsent(t.Context(), sid)
			if tc.alive || tc.err != nil {
				if err == nil || err.Error() != "Firecracker VM absence unproven" {
					t.Fatalf("unproven helper absence: %v", err)
				}
			} else {
				fcMust(t, err)
			}
			if driver.aliveChecks != 0 {
				t.Fatal("custody driver fell back to Alive")
			}
		})
	}
	t.Run("live accepted run", func(t *testing.T) {
		f, _, i, _ := fcSuspensionFixture(t)
		if err := f.ProveInstanceAbsent(t.Context(), i.ID); err == nil || err.Error() != "accepted run absence unproven" {
			t.Fatalf("live accepted run was not protected: %v", err)
		}
	})
	t.Run("owner mismatch", func(t *testing.T) {
		driver := &fcAbsentDriver{}
		f, n := newAbsenceEngine(t, driver)
		claim, err := n.Acquire(t.Context(), sid, t.TempDir(), 1000, 64<<20)
		fcMust(t, err)
		fcMust(t, claim.Finish(true, true))
		if err := f.ProveInstanceAbsent(t.Context(), sid); !errors.Is(err, errResidentOwner) || driver.aliveChecks != 0 {
			t.Fatalf("absence passed a foreign receipt: %v", err)
		}
		if a := n.Admission(1000, 64<<20); !a.Accepting {
			t.Fatalf("owner mismatch fenced unrelated admissions: %+v", a)
		}
	})
	t.Run("fallback and residue", func(t *testing.T) {
		driver := &fcAbsentDriver{}
		f, _ := newAbsenceEngine(t, driver)
		fcMust(t, f.ProveInstanceAbsent(t.Context(), sid))
		if driver.aliveChecks != 1 {
			t.Fatal("non-custody driver was not asked about VM absence")
		}
		for _, path := range []string{f.vmDir(sid), f.netPath(sid), f.materializedSnapshotDir(sid)} {
			fcMust(t, os.MkdirAll(filepath.Dir(path), 0700))
			fcMust(t, os.Symlink("missing-target", path))
			if err := f.ProveInstanceAbsent(t.Context(), sid); err == nil || err.Error() != "Firecracker VM residue remains" {
				t.Fatalf("dangling residue at %q did not block absence: %v", path, err)
			}
			fcMust(t, os.Remove(path))
		}
	})
}

func TestFirecrackerProveInstanceAbsentCancellation(t *testing.T) {
	const sid = "absent"
	t.Run("entry", func(t *testing.T) {
		driver := &fcAbsentDriver{}
		f, _ := newAbsenceEngine(t, driver)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := f.ProveInstanceAbsent(ctx, sid); !errors.Is(err, context.Canceled) || driver.aliveChecks != 0 {
			t.Fatalf("pre-cancelled absence proof reached native status: %v", err)
		}
	})
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"cancelled during ledger query", context.Canceled},
		{"ledger query deadline", context.DeadlineExceeded},
		{"genuine ledger error", errors.New("cannot read resource ledger")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			driver := &fcAbsentDriver{}
			f, n := newAbsenceEngine(t, driver)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			u := url.URL{Scheme: "file", Path: filepath.Join(n.cfg.StateDir, "resources.sqlite")}
			gate := &sqliteLedgerGate{dsn: u.String() + "?mode=ro", prefix: "SELECT pid,start_ticks,uid,owner",
				beforeQuery: func(queryCtx context.Context) error {
					if tc.err == context.Canceled {
						cancel()
						if !errors.Is(queryCtx.Err(), context.Canceled) {
							t.Error("ledger read did not receive the caller context")
						}
						return errors.New("SQLite read interrupted")
					}
					return tc.err
				}}
			withLedgerConnector(t, &n.readDB, gate, func() {
				err := f.ProveInstanceAbsent(ctx, sid)
				if !errors.Is(err, tc.err) || driver.aliveChecks != 0 {
					t.Fatalf("ledger error did not stop proof with the original cause: %v", err)
				}
			})
			if tc.err != context.Canceled && tc.err != context.DeadlineExceeded {
				n.observeSample()
				requireLedgerAdmissionFenced(t, n)
			} else if a := n.Admission(1000, 64<<20); !a.Accepting || n.ledgerErr != nil {
				t.Fatalf("read cancellation fenced admission: ledger=%v admission=%+v", n.ledgerErr, a)
			}
		})
	}
	for _, tc := range []struct {
		name  string
		alive bool
		err   error
	}{
		{"cancelled during Status with transport error", false, errors.New("helper transport interrupted")},
		{"cancelled during Status with dead result", false, nil},
		{"cancelled during Status with live result", true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			driver := &fcAbsenceStatusDriver{status: func(statusCtx context.Context, _ string) (firecracker.Status, error) {
				cancel()
				if !errors.Is(statusCtx.Err(), context.Canceled) {
					t.Error("helper Status did not receive the caller context")
				}
				return firecracker.Status{Alive: tc.alive}, tc.err
			}}
			f, _ := newAbsenceEngine(t, driver)
			if err := f.ProveInstanceAbsent(ctx, sid); !errors.Is(err, context.Canceled) {
				t.Fatalf("Status cancellation was not returned: %v", err)
			}
		})
	}
}

func TestFirecrackerPauseLostACKRedeliveryDoesNotRefreeze(t *testing.T) {
	f, driver, i, freezes := fcSuspensionFixture(t)
	intent := SuspensionIntent{Origin: "ready", OperationKey: "pause-one", FreezeKey: "pause-one"}
	driver.pauseErr = errors.New("pause ACK lost after mutation")
	if err := f.PauseResident(context.Background(), i, intent); err == nil {
		t.Fatal("lost pause ACK reported success")
	}
	record, err := f.w.readSuspension(i)
	if err != nil || record == nil || record.Phase != "pause-intent" || *freezes != 1 || record.VolumesSynced || f.ResidentVolumesSynced(i) {
		t.Fatalf("lost ACK must leave pause-intent after exactly one freeze: %+v freezes=%d err=%v", record, *freezes, err)
	}
	if err = f.ProveResidentPaused(context.Background(), i); err == nil {
		t.Fatal("pause-intent proven paused without its ACK")
	}
	driver.pauseErr = nil
	if err = f.PauseResident(context.Background(), i, intent); err != nil {
		t.Fatal(err)
	}
	if *freezes != 1 || driver.pauses != 2 {
		t.Fatalf("redelivery replayed freeze or skipped idempotent pause: freezes=%d pauses=%d", *freezes, driver.pauses)
	}
	if err = f.ProveResidentPaused(context.Background(), i); err != nil {
		t.Fatal(err)
	}
	if err = f.PauseResident(context.Background(), i, SuspensionIntent{Origin: "ready", OperationKey: "pause-two", FreezeKey: "pause-two"}); err == nil {
		t.Fatal("different operation accepted over an unsettled pause cycle")
	}
}

type fcAliasedSuspensionDriver struct {
	*fcCycleDriver
	t        *testing.T
	nativeID string
}

func (d *fcAliasedSuspensionDriver) checkNativeID(id string) {
	d.t.Helper()
	if id != d.nativeID {
		d.t.Fatalf("VMM received ID %q, want %q", id, d.nativeID)
	}
}

func (d *fcAliasedSuspensionDriver) State(ctx context.Context, id string) (string, error) {
	d.checkNativeID(id)
	return d.fcCycleDriver.State(ctx, id)
}

func (d *fcAliasedSuspensionDriver) Pause(ctx context.Context, id string) error {
	d.checkNativeID(id)
	return d.fcCycleDriver.Pause(ctx, id)
}

func (d *fcAliasedSuspensionDriver) Resume(ctx context.Context, id string) error {
	d.checkNativeID(id)
	return d.fcCycleDriver.Resume(ctx, id)
}

func (d *fcAliasedSuspensionDriver) CreateSnapshot(ctx context.Context, id, dir string) error {
	d.checkNativeID(id)
	return d.fcCycleDriver.CreateSnapshot(ctx, id, dir)
}

func (d *fcAliasedSuspensionDriver) CreateEphemeralSnapshot(ctx context.Context, id, dir string) error {
	d.checkNativeID(id)
	return d.fcCycleDriver.CreateEphemeralSnapshot(ctx, id, dir)
}

func (d *fcAliasedSuspensionDriver) CreateEphemeralDiffSnapshot(ctx context.Context, id, dir string) error {
	d.checkNativeID(id)
	return d.fcCycleDriver.CreateEphemeralDiffSnapshot(ctx, id, dir)
}

func TestFirecrackerAliasedCaptureAndSuspension(t *testing.T) {
	ctx := t.Context()
	f, d, i := fcCycleFixture(t)
	const nativeID = "sb-0123456789abcdef0123456789abcdef"
	bindTestAlias(t, f, i.ID, nativeID)
	f.driver = &fcAliasedSuspensionDriver{fcCycleDriver: d, t: t, nativeID: nativeID}

	origin, err := f.readVMOrigin(i.ID)
	fcMust(t, err)
	if origin.BaseSnapshotID != filepath.Base(f.template) {
		t.Fatalf("lost the physical VM's template origin: %+v", origin)
	}
	backingFound := false
	if !f.scanTemplateBackings(func(id string) bool {
		backingFound = backingFound || id == origin.BaseSnapshotID
		return true
	}) || !backingFound {
		t.Fatal("template inventory lost the physical VM's backing")
	}
	if used, ok := f.SandboxLocalBytes(i.ID, ""); !ok || used == 0 {
		t.Fatalf("allocated live disk is unavailable: %d, %v", used, ok)
	}
	pause := SuspensionIntent{Origin: "ready", OperationKey: "pause", FreezeKey: "pause"}
	fcMust(t, f.PauseResident(ctx, i, pause))
	fcMust(t, f.ProveResidentPaused(ctx, i))
	wake := SuspensionIntent{Origin: "paused", OperationKey: "wake", FreezeKey: pause.FreezeKey}
	fcMust(t, f.ResumeResident(ctx, i, core.Storage{}, wake))
	_, err = f.ProveSuspensionRunning(ctx, i, core.Storage{}, wake)
	fcMust(t, err)

	live := fcCycleSnapshot(i, "live")
	ref, err := f.Capture(ctx, i, live.ID)
	fcMust(t, err)
	if ref != live.EngineRef || d.state != "Running" {
		t.Fatalf("live capture did not publish or resume: ref=%q state=%q", ref, d.state)
	}
	origin, err = f.readVMOriginByNativeID(nativeID)
	fcMust(t, err)
	if !origin.DirtyBitmapReset {
		t.Fatal("full snapshot didn't record the physical run's dirty bitmap reset")
	}
	verifyCapture := func(s core.Snapshot) {
		t.Helper()
		fcMust(t, f.ProveSnapshot(ctx, s))
		desc, _, err := readFCDescriptor(filepath.Join(f.Config().Home, "snapshots", s.ID))
		fcMust(t, err)
		if desc.SourceID != i.ID || desc.TemplateID != i.TemplateID {
			t.Fatalf("capture lost the logical source: %+v", desc)
		}
	}
	verifyCapture(live)

	hibernated, restore := fcHibernate(t, f, i, "sleep")
	verifyCapture(hibernated)
	if used, ok := f.SandboxLocalBytes(i.ID, hibernated.ID); !ok || used <= 0 {
		t.Fatalf("allocated hibernation disk is unavailable: %d, %v", used, ok)
	}
	// Hibernation retired the aliased birth. Waking starts a new run, not
	// another execution under the retired native alias.
	f.driver = d
	fcMust(t, f.RestoreSuspended(ctx, i, core.Storage{}, hibernated, restore))
	_, err = f.ProveSuspensionRunning(ctx, i, core.Storage{}, restore)
	fcMust(t, err)
}

func TestFirecrackerFreezeCutVolumeWitness(t *testing.T) {
	for _, tc := range []struct {
		name     string
		enabled  bool
		replayed bool
		fails    bool
	}{
		{name: "freeze-sync-pause", enabled: true},
		{name: "restart-at-sync-intent", enabled: true, replayed: true},
		{name: "failed-sync", enabled: true, fails: true},
		{name: "guest-mounts-disabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, driver, i, freezes := fcSuspensionFixture(t)
			_, manifest := fcTemplateFixture(t, 1)
			f.validatedTemplate = manifest
			i.DiskSizeMB = manifest.DiskSizeMB
			f.SetGuestVolumeMounts(tc.enabled)
			intent := SuspensionIntent{Origin: "ready", OperationKey: "hibernate", FreezeKey: "hibernate"}
			drives := []FCVolumeDrive{
				{VolumeID: "rw", HostPath: "/images/rw", MountPath: "/workspace", SizeBytes: 4 << 20},
				{Slot: 2, VolumeID: "ro", HostPath: "/images/ro", MountPath: "/mnt/cache", SizeBytes: 8 << 20, ReadOnly: true},
			}
			ctx := WithVolumeDrives(t.Context(), drives)
			assertWitness := func(phase string, synced bool) {
				t.Helper()
				record, err := f.w.readSuspension(i)
				if err != nil || record == nil || record.Version != 3 || record.FrozenEnvdSHA256 != manifest.EnvdSHA256 ||
					record.Phase != phase || record.VolumesSynced != synced {
					t.Fatalf("witness at %s = %+v (%v); want synced=%t", phase, record, err, synced)
				}
			}
			if tc.replayed {
				// Simulate a crash after the durable freeze ACK but before
				// pause-intent, when a sync request may have already landed.
				run, err := f.fcSuspensionRun(t.Context(), i)
				fcMust(t, err)
				fcMust(t, f.w.writeSuspension(i, &suspensionWitness{
					Version: 3, Identity: suspensionIdentity(i), Run: run, Cycle: 1, Phase: "sync-volumes-intent",
					FreezeKey: intent.FreezeKey, OperationKey: intent.OperationKey, FrozenEnvdSHA256: manifest.EnvdSHA256,
				}))
			}
			var effects []string
			wantSynced := tc.enabled && !tc.fails
			driver.beforePause = func() {
				assertWitness("pause-intent", wantSynced)
				effects = append(effects, "pause")
			}
			original := f.w.client.Transport
			f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
				if driver.state != "Running" {
					t.Fatalf("accessed paused guest at %s", r.URL.Path)
				}
				switch r.URL.Path {
				case "/freeze":
					assertWitness("freeze-intent", false)
					effects = append(effects, "freeze")
					return original.RoundTrip(r)
				case guestvolume.SyncPath:
					assertWitness("sync-volumes-intent", false)
					defer r.Body.Close()
					req, err := decodeFCGuestVolumeRequest(r, i.AccessToken)
					fcMust(t, err)
					status := http.StatusNoContent
					switch req.Device {
					case "/dev/vdd":
						if req != (guestvolume.Request{Device: "/dev/vdd", MountPath: "/mnt/cache", SizeBytes: 8 << 20, ReadOnly: true}) {
							t.Fatalf("read-only sync request: %+v", req)
						}
						if tc.fails {
							status = http.StatusInternalServerError
						}
					case "/dev/vdb":
						if req != (guestvolume.Request{Device: "/dev/vdb", MountPath: "/workspace", SizeBytes: 4 << 20}) {
							t.Fatalf("writable sync request: %+v", req)
						}
					default:
						t.Fatalf("unexpected sync device: %q", req.Device)
					}
					effects = append(effects, req.Device)
					return &http.Response{StatusCode: status, Body: http.NoBody}, nil
				default:
					t.Fatalf("unexpected guest path %s", r.URL.Path)
					return nil, nil
				}
			})
			driver.pauseErr = errors.New("lost pause ACK")
			if err := f.PauseResidentPortable(ctx, i, intent); !errors.Is(err, driver.pauseErr) {
				t.Fatalf("lost ACK error: %v", err)
			}
			assertWitness("pause-intent", wantSynced)
			if f.ResidentVolumesSynced(i) {
				t.Fatal("pause without an ACK reported synced resident volumes")
			}
			driver.pauseErr = nil
			fcMust(t, f.PauseResidentPortable(ctx, i, intent))
			assertWitness("paused", wantSynced)
			fcMust(t, f.ProveResidentPaused(ctx, i))
			if f.ResidentVolumesSynced(i) != wantSynced {
				t.Fatalf("durable sync evidence = %t; want %t", f.ResidentVolumesSynced(i), wantSynced)
			}
			other := i
			other.AccessToken = strings.Repeat("b", 64)
			if f.ResidentVolumesSynced(other) {
				t.Fatal("sync evidence accepted for another execution identity")
			}
			fcMust(t, f.PauseResidentPortable(ctx, i, intent)) // durable ACK replay after node crash
			var wantEffects []string
			wantFreezes := 0
			if !tc.replayed {
				wantEffects = append(wantEffects, "freeze")
				wantFreezes++
			}
			if tc.enabled {
				wantEffects = append(wantEffects, "/dev/vdd", "/dev/vdb")
			}
			wantEffects = append(wantEffects, "pause", "pause")
			if !slices.Equal(effects, wantEffects) || *freezes != wantFreezes {
				t.Fatalf("effects %v with %d freezes; want %v with %d freezes", effects, *freezes, wantEffects, wantFreezes)
			}
		})
	}
}

func TestFirecrackerFreezeCutSyncDeadline(t *testing.T) {
	for _, tc := range []struct {
		name    string
		timeout time.Duration
		wantErr error
	}{
		{"caller-cancelled", 30 * time.Second, context.Canceled},
		{"caller-deadline", time.Second, context.DeadlineExceeded},
		{"guest-timeout", 30 * time.Second, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, driver, i, freezes := fcSuspensionFixture(t)
			f.w.config.OperationTimeoutSeconds = 30
			f.SetGuestVolumeMounts(true)
			intent := SuspensionIntent{Origin: "ready", OperationKey: "hibernate", FreezeKey: "hibernate"}
			drives := []FCVolumeDrive{{VolumeID: "work", HostPath: "/images/work", MountPath: "/workspace", SizeBytes: 4 << 20}}
			synctest.Test(t, func(t *testing.T) {
				base := WithVolumeDrives(t.Context(), drives)
				outer, cancel := context.WithTimeout(base, tc.timeout)
				defer cancel()
				original := f.w.client.Transport
				syncs := 0
				f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
					if r.URL.Path != guestvolume.SyncPath {
						return original.RoundTrip(r)
					}
					defer r.Body.Close()
					syncs++
					if syncs == 1 {
						if tc.wantErr == context.Canceled {
							cancel()
						}
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
					return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
				})
				start := time.Now()
				err := f.PauseResident(outer, i, intent)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("pause error = %v, want %v", err, tc.wantErr)
				}
				wantSyncs := 1
				if tc.wantErr != nil {
					wantSyncs = 2
					record, err := f.w.readSuspension(i)
					if err != nil || record == nil || record.Phase != "sync-volumes-intent" || record.VolumesSynced || driver.pauses != 0 {
						t.Fatalf("cancelled sync advanced the pause: record=%+v pauses=%d err=%v", record, driver.pauses, err)
					}
					fcMust(t, f.PauseResident(base, i, intent))
				} else if elapsed := time.Since(start); elapsed != 5*time.Second || outer.Err() != nil {
					t.Fatalf("guest timeout consumed %s of the live operation: %v", elapsed, outer.Err())
				}
				fcMust(t, f.ProveResidentPaused(base, i))
				if *freezes != 1 || driver.pauses != 1 || syncs != wantSyncs || f.ResidentVolumesSynced(i) != (tc.wantErr != nil) {
					t.Fatalf("freezes=%d syncs=%d pauses=%d synced=%t", *freezes, syncs, driver.pauses, f.ResidentVolumesSynced(i))
				}
			})
		})
	}
}

func TestFirecrackerSuspensionCyclesAcrossLeaseChanges(t *testing.T) {
	f, driver, i, freezes := fcSuspensionFixture(t)
	freezeTransport := f.w.client.Transport
	f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/unfreeze" || r.URL.Path == "/health" {
			return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: http.NoBody}, nil
		}
		return freezeTransport.RoundTrip(r)
	})
	first := SuspensionIntent{Origin: "ready", OperationKey: "pause-one", FreezeKey: "pause-one"}
	fcMust(t, f.PauseResident(t.Context(), i, first))

	// An existing v2 witness on disk is authenticated with its original
	// expiry and promoted on the next write, not discarded or re-frozen.
	record, err := f.w.readSuspension(i)
	fcMust(t, err)
	record.Identity = suspensionIdentityLegacyWithExpiry(i)
	raw, err := json.Marshal(record)
	fcMust(t, err)
	fcMust(t, os.WriteFile(f.w.suspensionPath(i), raw, 0600))
	fcMust(t, f.ProveResidentPaused(t.Context(), i))
	legacyV3 := *record
	legacyV3.Version, legacyV3.FrozenEnvdSHA256 = 3, strings.Repeat("a", 64)
	if !validSuspensionWitnessIdentity(i, &legacyV3) {
		t.Fatal("legacy portable witness rejected")
	}
	fcMust(t, f.ResumeResident(t.Context(), i, core.Storage{}, SuspensionIntent{Origin: "paused", OperationKey: "wake-one", FreezeKey: first.FreezeKey}))
	i.ExpiresAt = i.ExpiresAt.Add(-30 * time.Minute)
	if validSuspensionWitnessIdentity(i, record) {
		t.Fatal("legacy digest ignored the original expiry")
	}
	fcMust(t, f.PauseResident(t.Context(), i, SuspensionIntent{Origin: "ready", OperationKey: "pause-two", FreezeKey: "pause-two"}))
	i.ExpiresAt = i.ExpiresAt.Add(time.Hour)
	fcMust(t, f.ProveResidentPaused(t.Context(), i))
	second, err := f.w.readSuspension(i)
	fcMust(t, err)
	if second.Cycle != 2 || driver.pauses != 2 || *freezes != 2 || second.Identity != suspensionIdentity(i) {
		t.Fatal("new lease lost or duplicated a suspension cycle")
	}
	changed := i
	changed.QoS = &qos.WorkloadQoS{DriveRateLimit: &qos.TokenBucketLimit{OpsPerSec: 100}}
	if err := f.ProveResidentPaused(t.Context(), changed); err == nil {
		t.Fatal("different caller QoS reused the suspension witness")
	}
	i.AccessToken = strings.Repeat("b", 64)
	if err := f.ProveResidentPaused(t.Context(), i); err == nil {
		t.Fatal("a different execution token reused the suspension witness")
	}
}

func TestFirecrackerPausedProofRequiresObservedVMState(t *testing.T) {
	f, driver, i, _ := fcSuspensionFixture(t)
	if err := f.PauseResident(context.Background(), i, SuspensionIntent{Origin: "ready", OperationKey: "pause-one", FreezeKey: "pause-one"}); err != nil {
		t.Fatal(err)
	}
	// The witness alone is not the VM: a VMM that resumed outside the platform
	// must not be reported as paused.
	driver.state = "Running"
	if err := f.ProveResidentPaused(context.Background(), i); err == nil {
		t.Fatal("paused witness accepted while VMM reports Running")
	}
}

func TestFirecrackerSuspensionRefusesDifferentRun(t *testing.T) {
	f, driver, i, freezes := fcSuspensionFixture(t)
	if _, err := f.w.resources.db.Exec("UPDATE resident SET start_ticks=start_ticks+1 WHERE sid=?", i.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.PauseResident(context.Background(), i, SuspensionIntent{Origin: "ready", OperationKey: "pause-one", FreezeKey: "pause-one"}); err == nil || !strings.Contains(err.Error(), "run-ended") {
		t.Fatal("paused a VMM that is not the accepted execution")
	}
	if *freezes != 0 || driver.pauses != 0 {
		t.Fatalf("effects reached an unaccepted run: freezes=%d pauses=%d", *freezes, driver.pauses)
	}
	if record, err := f.w.readSuspension(i); err != nil || record != nil {
		t.Fatalf("witness written for an unaccepted run: %+v %v", record, err)
	}
}

func TestForgetSuspensionRemovesWitnessIdempotently(t *testing.T) {
	f, _, i, _ := fcSuspensionFixture(t)
	if err := f.PauseResident(context.Background(), i, SuspensionIntent{Origin: "ready", OperationKey: "pause-one", FreezeKey: "pause-one"}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := f.ForgetSuspension(context.Background(), i); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Lstat(f.w.suspensionPath(i)); !os.IsNotExist(err) {
		t.Fatalf("witness remains after deletion: %v", err)
	}
	if err := f.ForgetSuspension(context.Background(), core.Instance{ID: "../escape"}); err == nil {
		t.Fatal("accepted an invalid instance identity")
	}
}

func TestSuspensionWitnessV1RequiresLegacyPort(t *testing.T) {
	i := core.Instance{Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24983}}}
	identity, ok := suspensionIdentityV1(i)
	if !ok || identity == "" {
		t.Fatal("legacy execution lost its version 1 witness identity")
	}
	i.Ports[0].HostPort = 0
	if identity, ok := suspensionIdentityV1(i); identity != "" || ok {
		t.Fatal("direct execution acquired a legacy witness identity")
	}
}

// suspensionTransport stubs guest HTTP (envd) for engine unit tests.
type suspensionTransport func(*http.Request) (*http.Response, error)

func (f suspensionTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
