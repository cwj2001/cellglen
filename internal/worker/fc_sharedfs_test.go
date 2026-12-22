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

func TestFCSharedFSProvisionAndContinuation(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		airGapped                    bool
		spawnError, bootstrapRefusal bool
	}{
		{name: "networked"},
		{name: "air-gapped", airGapped: true},
		{name: "spawn-failure", spawnError: true},
		{name: "bootstrap-refusal", bootstrapRefusal: true},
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
				if socket != spawnSocket || vsock == nil || vsock.GuestCID != uint32(n.Index+2) || vsock.UDSPath != "/vsock/vsock.sock" ||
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
			guest := f.w.client.Transport
			f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/init":
					initialized = true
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
			fork := i
			fork.ID, fork.AccessToken = "unrelated", strings.Repeat("b", 64)
			if _, err := f.Restore(ctx, fork, core.Storage{}, snap); err == nil || !strings.Contains(err.Error(), "shared directory grants") {
				t.Fatalf("fork imported the source grants: %v", err)
			}
			mismatch := []firecracker.SharedDirMountSpec{{Name: "data", GuestPath: "/workspace/different", ReadOnly: true}}
			if _, err := f.Restore(WithSharedDirMounts(ctx, mismatch), fork, core.Storage{}, snap); err == nil || !strings.Contains(err.Error(), "shared directory grants") {
				t.Fatalf("fork accepted incompatible paths: %v", err)
			}
			fcMust(t, f.RestoreSuspended(ctx, i, core.Storage{}, snap, intent))
			if len(sessions) != 3 || bootstraps != 4 {
				t.Fatalf("continuation lost its grants, sessions=%d bootstraps=%d", len(sessions), bootstraps)
			}
			fcMust(t, f.Remove(ctx, i))
			assertClosed(sessions[2])
			assertNoSocket()
			spawnSocket = filepath.Join(f.w.config.Home, "vms", fork.ID, "sharedfs.sock")
			_, err = f.Restore(WithSharedDirMounts(ctx, mounts), fork, core.Storage{}, snap)
			fcMust(t, err)
			if len(sessions) != 4 || bootstraps != 5 {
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
