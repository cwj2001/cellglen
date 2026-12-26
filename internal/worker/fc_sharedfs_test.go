//go:build linux

package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/sharedfs"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/volumes"
)

func dialSharedFSTest(t *testing.T, path string) *sharedfs.Client {
	t.Helper()
	dir, err := os.Open(filepath.Dir(path))
	fcMust(t, err)
	defer dir.Close()
	conn, err := net.Dial("unix", fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), filepath.Base(path)))
	fcMust(t, err)
	client := sharedfs.NewClient(conn)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

type fcSharedFSTestDriver struct {
	*fcRewindDriver
	beforeStart func(string, *firecracker.VsockConfig, fcNetwork)
	bootErr     error
}

func (d *fcSharedFSTestDriver) Boot(_ context.Context, _ string, machine firecracker.Machine, _ string, n fcNetwork, _ RuntimeCPUPlacement) (fcRun, error) {
	d.beforeStart(machine.SharedFSSock, machine.Vsock, n)
	if d.bootErr != nil {
		return fcRun{}, d.bootErr
	}
	d.ram, d.dirty = make([]byte, 16*fcSparsePageSize), make(map[int]bool)
	return d.start()
}

func (d *fcSharedFSTestDriver) Restore(ctx context.Context, id string, snap fcSnapshot, disk string, n fcNetwork, p RuntimeCPUPlacement) (fcRun, error) {
	d.beforeStart(snap.SharedFSSock, snap.Vsock, n)
	return d.fcRewindDriver.Restore(ctx, id, snap, disk, n, p)
}

func TestFirecrackerReloadSharedFSFromDisabled(t *testing.T) {
	f := new(Firecracker)
	defer f.CloseSharedFS()
	mounts := []firecracker.SharedDirMountSpec{{Name: "docs", GuestPath: "/mnt/shared", ReadOnly: true}}
	fcMust(t, f.ReloadSharedFS(sharedfs.Config{}))
	if !errors.Is(f.validateSharedFS(mounts), sharedfs.ErrDisabled) {
		t.Fatal("disabled worker allowed mounts")
	}
	cfg := sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{sharedfs.DefaultExportConfig("docs", t.TempDir())}}
	fcMust(t, f.ReloadSharedFS(cfg))
	fcMust(t, f.validateSharedFS(mounts))
	_, err := f.sharedFS.Load().NewServer("live", mounts)
	fcMust(t, err)
	fcMust(t, f.ReloadSharedFS(sharedfs.Config{}))
	if !f.sharedFSActive("live") || !errors.Is(f.validateSharedFS(mounts), sharedfs.ErrDisabled) {
		t.Fatal("disable must retire exports without retiring issued grants")
	}
	fcMust(t, f.ReloadSharedFS(cfg))
	fcMust(t, f.validateSharedFS(mounts))
	fcMust(t, f.stopSharedFSForVM("live"))
	if f.sharedFSActive("live") {
		t.Fatal("retained grant was not releasable after reload")
	}
}

func TestBootstrapSharedFSOmitsHostSubPath(t *testing.T) {
	mounts := []firecracker.SharedDirMountSpec{
		{Name: "data", GuestPath: "/mnt/data", SubPath: "org/tenant", ReadOnly: true},
		{Name: "scratch", GuestPath: "/mnt/work", SubPath: "private/work"},
	}
	original := slices.Clone(mounts)
	i := core.Instance{Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24983}}, AccessToken: strings.Repeat("a", 64)}
	for _, reconnect := range []bool{false, true} {
		// Older envd templates reject any field outside this guest schema.
		var req struct {
			Mounts []struct {
				Name, GuestPath string
				ReadOnly        bool
			}
			Reconnect bool
		}
		w := Worker{client: &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodPost || r.URL.Path != "/bootstrap/sharedfs-v1" {
				t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
			}
			d := json.NewDecoder(r.Body)
			d.DisallowUnknownFields()
			fcMust(t, d.Decode(&req))
			return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
		})}}
		fcMust(t, w.bootstrapSharedFS(t.Context(), i, mounts, reconnect))
		if !slices.Equal(mounts, original) || req.Reconnect != reconnect || len(req.Mounts) != len(mounts) {
			t.Fatalf("bootstrap changed grants or reconnect state: %+v, %+v", mounts, req)
		}
		for j, got := range req.Mounts {
			want := original[j]
			if got.Name != want.Name || got.GuestPath != want.GuestPath || got.ReadOnly != want.ReadOnly {
				t.Fatalf("wrong guest grant %d: %+v", j, got)
			}
		}
	}
}

func TestPausedSharedFSRequiresRetainedListener(t *testing.T) {
	ctx := t.Context()
	f, _, i := fcCycleFixture(t)
	n, err := f.readNetwork(i.ID)
	fcMust(t, err)
	n.SharedDirs = []firecracker.SharedDirMountSpec{{Name: "data", GuestPath: "/mnt/data", ReadOnly: true}}
	fcMust(t, f.writeNetwork(i.ID, n))
	cfg := sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{sharedfs.DefaultExportConfig("data", t.TempDir())}}
	fcMust(t, f.ReloadSharedFS(cfg))
	defer f.CloseSharedFS()
	fcMust(t, f.startSharedFSForVM(ctx, i.ID, n.SharedDirs))
	fcMust(t, f.PauseResident(ctx, i, SuspensionIntent{Origin: "ready", FreezeKey: "pause", OperationKey: "pause"}))
	fcMust(t, f.ProveResidentPaused(ctx, i))
	if f.sharedFSActive(i.ID) {
		t.Fatal("proof reopened a paused listener")
	}

	// Restarting the manager restores the export, not the socket inode
	// bind-mounted in this VMM's jail.
	fcMust(t, f.CloseSharedFS())
	fcMust(t, f.ReloadSharedFS(cfg))
	if err := f.ProveResidentPaused(ctx, i); err == nil || !strings.Contains(err.Error(), "listener unavailable") {
		t.Fatalf("proved resident with a dead listener: %v", err)
	}
}

func TestFCSharedFSProvisionAndContinuation(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		airGapped                    bool
		spawnError, bootstrapRefusal bool
		lostThawACK                  bool
	}{
		{name: "networked"},
		{name: "air-gapped", airGapped: true},
		{name: "spawn-failure", spawnError: true},
		{name: "bootstrap-refusal", bootstrapRefusal: true},
		{name: "lost-restore-thaw-ack", lostThawACK: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f, cycle, i := fcCycleFixture(t)
			fcMust(t, f.Remove(ctx, i))
			fcMust(t, os.Truncate(os.Getenv("N1_CALLS"), 0))
			f.validatedTemplate.Vsock = tc.airGapped
			f.maxSlots = 11
			cfg := sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{sharedfs.DefaultExportConfig("data", t.TempDir())}}
			manager, err := sharedfs.NewManager(cfg)
			fcMust(t, err)
			fcMust(t, f.SetSharedFSManager(manager))
			t.Cleanup(func() { fcMust(t, f.CloseSharedFS()) })
			mounts := []firecracker.SharedDirMountSpec{{Name: "data", GuestPath: "/workspace/shared", ReadOnly: true}}
			path := filepath.Join(f.w.config.Home, "vms", i.ID, "sharedfs.sock")
			spawnSocket := path
			var sessions []*sharedfs.Client
			var capturedCID uint32
			driver := &fcSharedFSTestDriver{fcRewindDriver: &fcRewindDriver{fcCycleDriver: cycle}}
			driver.beforeStart = func(socket string, vsock *firecracker.VsockConfig, n fcNetwork) {
				t.Helper()
				if socket != spawnSocket || vsock == nil || vsock.GuestCID != firecracker.VsockMinGuestCID || vsock.UDSPath != "/vsock/vsock.sock" ||
					n.Vsock != tc.airGapped || (n.Namespace == "") != tc.airGapped {
					t.Fatalf("invalid device attachment: socket=%q vsock=%+v network=%+v", socket, vsock, n)
				}
				if capturedCID == 0 {
					capturedCID = vsock.GuestCID
				} else if vsock.GuestCID != capturedCID {
					t.Fatal("restore chose a different CID than the captured machine")
				}
				client := dialSharedFSTest(t, socket)
				ro, err := client.Hello("data")
				if !ro || err != nil {
					t.Fatalf("grant must be usable and read-only before spawn: %t, %v", ro, err)
				}
				sessions = append(sessions, client)
			}
			if tc.spawnError {
				driver.bootErr = errors.New("spawn refused after binding listener")
			}
			f.driver = driver
			initialized, bootstraps := false, 0
			dropThawACK := false
			guest := f.w.client.Transport
			f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/init":
					initialized = true
				case "/unfreeze":
					if dropThawACK {
						res, err := guest.RoundTrip(r)
						fcMust(t, err)
						res.Body.Close()
						return nil, errors.New("lost thaw acknowledgement")
					}
				case "/bootstrap/sharedfs-v1":
					var req struct {
						Mounts    []firecracker.SharedDirMountSpec
						Reconnect bool
					}
					fcMust(t, json.NewDecoder(r.Body).Decode(&req))
					user, _, basic := r.BasicAuth()
					if !initialized || !basic || user != "root" || r.Method != http.MethodPost ||
						r.Header.Get("X-Access-Token") != i.AccessToken || !slices.Equal(req.Mounts, mounts) || req.Reconnect != (bootstraps != 0) {
						t.Fatalf("unexpected shared directory bootstrap: %+v", req)
					}
					bootstraps++
					status := http.StatusNoContent
					if tc.bootstrapRefusal {
						status = http.StatusServiceUnavailable
					}
					return &http.Response{StatusCode: status, Header: http.Header{}, Body: http.NoBody}, nil
				}
				return guest.RoundTrip(r)
			})
			_, err = f.Provision(WithSharedDirMounts(ctx, mounts), i, core.Storage{})
			assertClosed := func(client *sharedfs.Client) {
				t.Helper()
				if _, err := client.Statfs(); err == nil {
					t.Fatal("retired session retained access to its export")
				}
			}
			assertNoSocket := func() {
				t.Helper()
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("listener not removed: %v", err)
				}
			}
			if tc.spawnError {
				if !errors.Is(err, driver.bootErr) || len(sessions) != 1 || bootstraps != 0 {
					t.Fatalf("unexpected failed start: %v", err)
				}
				assertClosed(sessions[0])
				assertNoSocket()
				return
			}
			if tc.bootstrapRefusal {
				var startup *StartupError
				if !errors.As(err, &startup) || !startup.NativeStarted() || !startup.CleanupComplete() ||
					len(sessions) != 1 || bootstraps != 1 || cycle.process != nil {
					t.Fatalf("bootstrap refusal left native or listener custody unsettled: %v", err)
				}
				assertClosed(sessions[0])
				assertNoSocket()
				return
			}
			fcMust(t, err)
			if bootstraps != 1 || f.usesVsock(i.ID) != tc.airGapped {
				t.Fatal("shared directories changed envd transport or were not mounted")
			}
			f.validatedTemplate.VolumeSlots = 1
			f.driver = &fcLiveVolumeTestDriver{fcDriver: driver, attach: func(context.Context, string, int, string, bool) error {
				t.Fatal("volume attachment over a shared directory reached the VMM")
				return nil
			}}
			if err := f.AttachLiveVolume(ctx, i, FCVolumeDrive{VolumeID: "disk", HostPath: "/images/disk"}); !errors.Is(err, volumes.ErrInvalidInput) {
				t.Fatalf("volume attachment over shared directory: %v", err)
			}
			f.driver = driver
			f.validatedTemplate.VolumeSlots = 0
			p := SuspensionIntent{Origin: "ready", FreezeKey: "pause-shared", OperationKey: "pause-shared"}
			fcMust(t, f.PauseResident(ctx, i, p))
			assertClosed(sessions[0])
			blocked := dialSharedFSTest(t, path)
			if _, err := blocked.Hello("data"); err == nil {
				t.Fatal("paused sandbox admitted a new shared directory session")
			}
			fcMust(t, f.ResumeResident(ctx, i, core.Storage{}, SuspensionIntent{Origin: "paused", FreezeKey: p.FreezeKey, OperationKey: "wake-shared"}))
			resident := dialSharedFSTest(t, path)
			_, err = resident.Hello("data")
			fcMust(t, err)

			step := fcCycleSnapshot(i, "shared-step")
			_, _, err = f.CaptureStepInPlace(ctx, i, step.ID)
			fcMust(t, err)
			fcMust(t, f.RestoreStepInPlace(ctx, i, core.Storage{}, step))
			assertClosed(resident)

			snap, intent := fcHibernate(t, f, i, "shared-hibernate")
			assertClosed(sessions[1])
			assertNoSocket()
			// A different sandbox has claimed the slot recorded at capture.
			capturedSlot := driver.network.Index
			_, err = f.reserveSlot("occupant", fcNetwork{Index: capturedSlot, Vsock: true})
			fcMust(t, err)
			fork := i
			fork.ID, fork.AccessToken = "unrelated", strings.Repeat("b", 64)
			if _, err := f.Restore(ctx, fork, core.Storage{}, snap); err == nil || !strings.Contains(err.Error(), "shared directory grants") {
				t.Fatalf("fork imported the source grants: %v", err)
			}
			mismatch := []firecracker.SharedDirMountSpec{{Name: "data", GuestPath: "/workspace/different", ReadOnly: true}}
			if _, err := f.Restore(WithSharedDirMounts(ctx, mismatch), fork, core.Storage{}, snap); err == nil || !strings.Contains(err.Error(), "shared directory grants") {
				t.Fatalf("fork accepted incompatible paths: %v", err)
			}
			dropThawACK = tc.lostThawACK
			err = f.RestoreSuspended(ctx, i, core.Storage{}, snap, intent)
			if tc.lostThawACK {
				var failure *StartupError
				if !errors.As(err, &failure) || failure.CleanupComplete() || !failure.NativeStarted() || cycle.process == nil || !f.sharedFSActive(i.ID) {
					t.Fatalf("thaw uncertainty must retain the VM and its listener: %v", err)
				}
				_, err = sessions[2].Statfs()
				fcMust(t, err)
				reconnected := dialSharedFSTest(t, path)
				_, err = reconnected.Hello("data")
				fcMust(t, err)
				fcMust(t, f.Remove(ctx, i))
				assertClosed(reconnected)
				assertNoSocket()
				return
			}
			fcMust(t, err)
			if driver.network.Index == capturedSlot || driver.network.Index == 0 {
				t.Fatalf("restore did not move off occupied slot %d: %+v", capturedSlot, driver.network)
			}
			if len(sessions) != 3 || bootstraps != 5 {
				t.Fatalf("continuation lost its grants, sessions=%d bootstraps=%d", len(sessions), bootstraps)
			}
			fcMust(t, f.Remove(ctx, i))
			assertClosed(sessions[2])
			assertNoSocket()
			spawnSocket = filepath.Join(f.w.config.Home, "vms", fork.ID, "sharedfs.sock")
			_, err = f.Restore(WithSharedDirMounts(ctx, mounts), fork, core.Storage{}, snap)
			fcMust(t, err)
			if len(sessions) != 4 || bootstraps != 6 {
				t.Fatal("compatible explicit fork did not establish independent access")
			}
			fcMust(t, f.Remove(ctx, fork))
			assertClosed(sessions[3])
			if tc.airGapped && len(fcBytes(t, os.Getenv("N1_CALLS"))) != 0 {
				t.Fatal("air-gapped shared-directory VM acquired a network namespace")
			}
		})
	}
}

type sharedFSCaptureDriver struct {
	*fcCycleDriver
	lostACK error
}

func (d *sharedFSCaptureDriver) CreateSnapshot(ctx context.Context, id, dir string) error {
	return errors.Join(d.fcCycleDriver.CreateSnapshot(ctx, id, dir), d.lostACK)
}

func (d *sharedFSCaptureDriver) CreateDiffSnapshot(ctx context.Context, id, dir string) error {
	return errors.Join(d.fcCycleDriver.CreateDiffSnapshot(ctx, id, dir), d.lostACK)
}

func TestFCSharedFSReconnectBeforeCaptureThaw(t *testing.T) {
	for _, step := range []bool{false, true} {
		for _, failure := range []string{"none", "lost-snapshot-ack", "reconnect-refused"} {
			t.Run(fmt.Sprintf("step=%t/%s", step, failure), func(t *testing.T) {
				ctx := t.Context()
				f, cycle, i := fcCycleFixture(t)
				driver := &sharedFSCaptureDriver{fcCycleDriver: cycle}
				if failure == "lost-snapshot-ack" {
					driver.lostACK = errors.New("snapshot dispatched but acknowledgement lost")
				}
				f.driver = driver
				n, err := f.readNetwork(i.ID)
				fcMust(t, err)
				n.SharedDirs = []firecracker.SharedDirMountSpec{{Name: "data", GuestPath: "/mnt/data", ReadOnly: true}}
				fcMust(t, f.writeNetwork(i.ID, n))
				manager, err := sharedfs.NewManager(sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{sharedfs.DefaultExportConfig("data", t.TempDir())}})
				fcMust(t, err)
				fcMust(t, f.SetSharedFSManager(manager))
				t.Cleanup(func() { fcMust(t, f.CloseSharedFS()) })
				fcMust(t, f.startSharedFSForVM(ctx, i.ID, n.SharedDirs))
				var events []string
				guest := f.w.client.Transport
				f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
					switch r.URL.Path {
					case "/bootstrap/sharedfs-v1":
						var req struct {
							Mounts    []firecracker.SharedDirMountSpec
							Reconnect bool
						}
						fcMust(t, json.NewDecoder(r.Body).Decode(&req))
						if !req.Reconnect || !slices.Equal(req.Mounts, n.SharedDirs) || driver.state != "Running" || driver.lastType == "" {
							t.Fatalf("reconnect outside resume window: %+v, state=%s, capture=%s", req, driver.state, driver.lastType)
						}
						events = append(events, "reconnect")
						status := http.StatusNoContent
						if failure == "reconnect-refused" {
							status = http.StatusServiceUnavailable
						}
						return &http.Response{StatusCode: status, Body: http.NoBody}, nil
					case "/unfreeze":
						events = append(events, "thaw")
					}
					return guest.RoundTrip(r)
				})
				var ref string
				if step {
					ref, _, err = f.CaptureStepInPlace(ctx, i, "live-step")
				} else {
					ref, err = f.Capture(ctx, i, "live")
				}
				switch failure {
				case "reconnect-refused":
					if err == nil || ref != "" || !slices.Contains(events, "reconnect") || slices.Contains(events, "thaw") {
						t.Fatalf("thawed or published with disconnected mounts: %q %v %v", ref, events, err)
					}
					return
				case "lost-snapshot-ack":
					if !errors.Is(err, driver.lostACK) || ref != "" {
						t.Fatalf("lost snapshot error: %q %v", ref, err)
					}
				default:
					fcMust(t, err)
				}
				if !slices.Equal(events, []string{"reconnect", "thaw"}) {
					t.Fatalf("capture recovery order: %v", events)
				}
			})
		}
	}
}

func TestFCSharedFSAdmissionRejectsBeforeNativeWork(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
		export  string
		want    error
	}{{"disabled", false, "data", sharedfs.ErrDisabled}, {"missing", true, "missing", syscall.EACCES}, {"writable-on-read-only", true, "data", syscall.EROFS}} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, i := fcCycleFixture(t)
			fcMust(t, f.Remove(t.Context(), i))
			fcMust(t, os.Truncate(os.Getenv("N1_CALLS"), 0))
			manager, err := sharedfs.NewManager(sharedfs.Config{Enabled: tc.enabled, Exports: []sharedfs.ExportConfig{sharedfs.DefaultExportConfig("data", t.TempDir())}})
			fcMust(t, err)
			fcMust(t, f.SetSharedFSManager(manager))
			t.Cleanup(func() { fcMust(t, f.CloseSharedFS()) })
			ctx := WithSharedDirMounts(t.Context(), []firecracker.SharedDirMountSpec{{Name: tc.export, GuestPath: "/workspace/shared"}})
			_, err = f.Provision(ctx, i, core.Storage{})
			var startup *StartupError
			if !errors.Is(err, tc.want) || !errors.As(err, &startup) || startup.NativeStarted() || !startup.CleanupComplete() {
				t.Fatalf("unsafe grant did not fail before native work: %v", err)
			}
			if trace := fcBytes(t, os.Getenv("N1_CALLS")); len(trace) != 0 {
				t.Fatalf("refused grant changed networking: %s", trace)
			}
		})
	}
}
