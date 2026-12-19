package worker

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/volumes"
)

type fcStagedDrives struct {
	fcDriver
	id     string
	drives []FCVolumeDrive
}

func (d *fcStagedDrives) ConfigureVolumeDrives(_ context.Context, id string, drives []FCVolumeDrive) error {
	d.id, d.drives = id, drives
	return nil
}

func TestFCStartupVolumeDrives(t *testing.T) {
	f, cycle, i := fcCycleFixture(t)
	fcMust(t, f.Remove(t.Context(), i))
	driver := &fcStagedDrives{fcDriver: cycle}
	f.driver = driver
	ctx := WithVolumeDrives(t.Context(), []FCVolumeDrive{{VolumeID: "disk", HostPath: "relative"}})
	_, err := f.Provision(ctx, i, core.Storage{})
	var startup *StartupError
	if !errors.Is(err, volumes.ErrInvalidInput) || !errors.As(err, &startup) || startup.NativeStarted() || driver.id != "" {
		t.Fatalf("invalid drive reached native startup: %v", err)
	}

	drive := FCVolumeDrive{VolumeID: "disk", HostPath: "/images/disk", ReadOnly: true}
	ctx = WithVolumeDrives(t.Context(), []FCVolumeDrive{drive})
	mounts := 0
	next := f.w.client.Transport
	f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/process.Process/Start" {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			if strings.Contains(string(body), "mount -o ro -- '/dev/vdb' '/workspace'") {
				mounts++
			}
		}
		return next.RoundTrip(r)
	})
	f.SetGuestVolumeMounts(true)
	_, err = f.Provision(ctx, i, core.Storage{})
	fcMust(t, err)
	drive.DriveID, drive.GuestDev, drive.MountPath = "vol0", "/dev/vdb", "/workspace"
	if driver.id != i.ID || !reflect.DeepEqual(driver.drives, []FCVolumeDrive{drive}) || mounts != 1 {
		t.Fatalf("startup drives = %q %+v, mounts = %d", driver.id, driver.drives, mounts)
	}
	fcMust(t, f.Remove(t.Context(), i))

	f.driver = cycle
	f.SetGuestVolumeMounts(false)
	resolver, err := DirectFCSocketResolver(t.TempDir())
	fcMust(t, err)
	serveFCBalloon(t, resolver, i.ID, fcBalloonSequence(t,
		fcBalloonExchange{"PUT", "/drives/vol0", `{"drive_id":"vol0","path_on_host":"/images/disk","is_root_device":false,"is_read_only":true}`, 204, ""},
	))
	f.SetVolumeSocketResolver(resolver)
	_, err = f.Provision(ctx, i, core.Storage{})
	fcMust(t, err)
	if mounts != 1 {
		t.Fatalf("guest mount ran while disabled: %d", mounts)
	}
}

func TestValidateFCVolumeDrives(t *testing.T) {
	drives := make([]FCVolumeDrive, 8)
	for i := range drives {
		drives[i] = FCVolumeDrive{VolumeID: fmt.Sprintf("disk-%d", i), HostPath: fmt.Sprintf("/images/disk-%d", i), MountPath: fmt.Sprintf("/data/disk-%d", i)}
	}
	drives[0].MountPath, drives[0].ReadOnly = "", true
	drives[0].SizeBytes, drives[0].FenceToken = 123, 456
	drives[7].DriveID, drives[7].GuestDev = "vol7", "/dev/vdi"
	normalized, err := ValidateFCVolumeDrives(drives)
	if err != nil {
		t.Fatal(err)
	}
	if len(normalized) != len(drives) {
		t.Fatalf("got %d drives, want %d", len(normalized), len(drives))
	}
	for i, got := range normalized {
		want := drives[i]
		want.DriveID, want.GuestDev = fmt.Sprintf("vol%d", i), fmt.Sprintf("/dev/vd%c", 'b'+i)
		if i == 0 {
			want.MountPath = volumes.DefaultMountPath
		}
		if got != want {
			t.Errorf("drive %d: got %+v, want %+v", i, got, want)
		}
	}
	normalized[1].VolumeID = "changed"
	if drives[0].DriveID != "" || drives[0].GuestDev != "" || drives[0].MountPath != "" || drives[1].VolumeID != "disk-1" {
		t.Fatalf("validation mutated its input: %+v", drives)
	}

	for _, tc := range []struct {
		name   string
		change func(*FCVolumeDrive)
	}{
		{"relative host path", func(d *FCVolumeDrive) { d.HostPath = "images/vol" }},
		{"noncanonical host path", func(d *FCVolumeDrive) { d.HostPath = "/images/../vol" }},
		{"host path with NUL", func(d *FCVolumeDrive) { d.HostPath = "/images/bad\x00vol" }},
		{"wrong drive ID", func(d *FCVolumeDrive) { d.DriveID = "vol1" }},
		{"wrong device", func(d *FCVolumeDrive) { d.GuestDev = "/dev/vda" }},
		{"invalid mount", func(d *FCVolumeDrive) { d.MountPath = "/app" }},
		{"invalid volume ID", func(d *FCVolumeDrive) { d.VolumeID = "../bad" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := drives[0]
			tc.change(&d)
			if _, err := ValidateFCVolumeDrives([]FCVolumeDrive{d}); !errors.Is(err, volumes.ErrInvalidInput) {
				t.Fatalf("got %v, want ErrInvalidInput", err)
			}
		})
	}
	if _, err := ValidateFCVolumeDrives(append(drives, FCVolumeDrive{VolumeID: "disk-8", HostPath: "/images/disk-8", MountPath: "/data/disk-8"})); !errors.Is(err, volumes.ErrInvalidInput) {
		t.Fatalf("9 drives: got %v, want ErrInvalidInput", err)
	}
}

func TestVolumeDrivesContextCopies(t *testing.T) {
	if got := VolumeDrivesFromContext(t.Context()); len(got) != 0 {
		t.Fatalf("unconfigured context returned %+v", got)
	}
	want := FCVolumeDrive{VolumeID: "disk", HostPath: "/images/disk", MountPath: "/data", ReadOnly: true}
	input := []FCVolumeDrive{want}
	ctx := WithVolumeDrives(t.Context(), input)
	input[0].HostPath = "/images/replaced"
	got := VolumeDrivesFromContext(ctx)
	if !reflect.DeepEqual(got, []FCVolumeDrive{want}) {
		t.Fatalf("context observed caller mutation: %+v", got)
	}
	got[0].MountPath = "/workspace"
	if got := VolumeDrivesFromContext(ctx); !reflect.DeepEqual(got, []FCVolumeDrive{want}) {
		t.Fatalf("context observed result mutation: %+v", got)
	}
}

func TestConfigureFCVolumeDrivesWire(t *testing.T) {
	resolver, err := DirectFCSocketResolver(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	serveFCBalloon(t, resolver, "vm", fcBalloonSequence(t,
		fcBalloonExchange{method: http.MethodPut, path: "/drives/vol0", body: `{"drive_id":"vol0","path_on_host":"/images/one","is_root_device":false,"is_read_only":false}`, status: http.StatusNoContent},
		fcBalloonExchange{method: http.MethodPut, path: "/drives/vol1", body: `{"drive_id":"vol1","path_on_host":"/images/two","is_root_device":false,"is_read_only":true}`, status: http.StatusBadRequest, response: `{"fault_message":"drive rejected"}`},
	))
	drives := []FCVolumeDrive{
		{VolumeID: "one", HostPath: "/images/one", SizeBytes: 42, FenceToken: 5},
		{VolumeID: "two", HostPath: "/images/two", MountPath: "/data", ReadOnly: true},
		{VolumeID: "three", HostPath: "/images/three", MountPath: "/mnt"},
	}
	var apiErr *FCBalloonAPIError
	err = ConfigureFCVolumeDrives(t.Context(), resolver, "vm", drives)
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest || apiErr.Path != "/drives/vol1" || apiErr.FaultMessage != "drive rejected" {
		t.Fatalf("got %v, want the Firecracker error for vol1", err)
	}
	// The configured socket expects no further requests, including from invalid batches.
	drives[2].GuestDev = "/dev/vda"
	if err := ConfigureFCVolumeDrives(t.Context(), resolver, "vm", drives); !errors.Is(err, volumes.ErrInvalidInput) {
		t.Fatalf("got %v, want ErrInvalidInput", err)
	}
}

func TestFCGuestVolumeDriveCommands(t *testing.T) {
	i := core.Instance{AccessToken: "volume-access-token", Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24983}}}
	drives := []FCVolumeDrive{
		{VolumeID: "one", HostPath: "/images/one"},
		{VolumeID: "two", HostPath: "/images/two", MountPath: "/data/a'$(touch${IFS}bad);*", ReadOnly: true},
	}
	const quotedPath = `'/data/a'"'"'$(touch${IFS}bad);*'`
	wantScripts := []string{
		"mkdir -p -- '/workspace'\nmount -- '/dev/vdb' '/workspace'\n" +
			"mkdir -p -- " + quotedPath + "\nmount -o ro -- '/dev/vdc' " + quotedPath + "\n",
		"umount -- " + quotedPath + "\numount -- '/workspace'\n",
	}
	calls := 0
	f := &Firecracker{w: &Worker{client: &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		if r.Method != http.MethodPost || r.URL.Path != "/process.Process/Start" || r.Header.Get("X-Access-Token") != i.AccessToken {
			t.Errorf("unexpected guest request: %s %s headers=%v", r.Method, r.URL, r.Header)
		}
		if calls >= len(wantScripts) {
			t.Error("unexpected extra shell call")
			return guestProcessResponse(1), nil
		}
		var header [5]byte
		if _, err := io.ReadFull(r.Body, header[:]); err != nil {
			return nil, err
		}
		var request struct {
			Process struct {
				Args []string `json:"args"`
			} `json:"process"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, int64(binary.BigEndian.Uint32(header[1:])))).Decode(&request); err != nil {
			return nil, err
		}
		if want := []string{"-eu", "-c", wantScripts[calls]}; !reflect.DeepEqual(request.Process.Args, want) {
			t.Errorf("guest command %d: got %q, want %q", calls, request.Process.Args, want)
		}
		calls++
		return guestProcessResponse(0), nil
	})}}}
	for _, command := range []func(context.Context, core.Instance, []FCVolumeDrive) error{f.MountGuestVolumeDrives, f.UnmountGuestVolumeDrives} {
		if err := command(t.Context(), i, drives); err != nil {
			t.Fatal(err)
		}
	}
	if calls != len(wantScripts) {
		t.Fatalf("got %d guest calls, want %d", calls, len(wantScripts))
	}
}
