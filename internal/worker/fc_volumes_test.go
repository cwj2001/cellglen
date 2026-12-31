package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestvolume"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/volumes"
)

func TestNewFirecrackerMountsGuestVolumesByDefault(t *testing.T) {
	c, _ := fcTemplateFixture(t, 1)
	c.Helper = "/opt/vmm-helper"
	// The real helper config must be owned by root.
	load := loadFCJailConfig
	t.Cleanup(func() { loadFCJailConfig = load })
	loadFCJailConfig = func(string) (firecracker.JailConfig, error) {
		return firecracker.JailConfig{Home: c.Home, Firecracker: c.Firecracker, Kernel: c.Kernel, NodeUID: os.Getuid(), StateDir: c.Home, CgroupRoot: c.Home, Slots: 1}, nil
	}
	resources := openNumeric(t, filepath.Join(t.TempDir(), "resources"), Guaranteed, 8<<30, numericReader())
	resources.cfg.RuntimeCPU = &RuntimeCPUConfig{Root: c.Home, ScaleByVCPU: true}
	f, err := NewFirecracker(c, resources)
	fcMust(t, err)
	if !f.mountGuestVolumes {
		t.Fatal("NewFirecracker left guest volume mounting disabled")
	}
}

type fcVolumeRestoreDriver struct {
	fcDriver
	input fcSnapshot
}

func (d *fcVolumeRestoreDriver) Restore(ctx context.Context, id string, input fcSnapshot, disk string, n fcNetwork, p RuntimeCPUPlacement) (fcRun, error) {
	d.input = input
	return d.fcDriver.Restore(ctx, id, input, disk, n, p)
}

func TestFCStartupVolumeDrives(t *testing.T) {
	f, cycle, i := fcCycleFixture(t)
	fcMust(t, f.Remove(t.Context(), i))
	driver := &fcVolumeRestoreDriver{fcDriver: cycle}
	f.driver = driver
	drive := FCVolumeDrive{VolumeID: "disk", HostPath: "/images/disk"}
	for _, tc := range []struct {
		name, path string
		slots      int
		readOnly   bool
	}{
		{"invalid path", "relative", 1, false},
		{"missing slots", drive.HostPath, 0, false},
		{"read-only missing slots", drive.HostPath, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.validatedTemplate.VolumeSlots = tc.slots
			ctx := WithVolumeDrives(t.Context(), []FCVolumeDrive{{VolumeID: "disk", HostPath: tc.path, ReadOnly: tc.readOnly}})
			_, err := f.Provision(ctx, i, core.Storage{})
			var startup *StartupError
			if !errors.As(err, &startup) || startup.NativeStarted() || len(driver.input.VolumePaths) != 0 {
				t.Fatalf("unsupported drive reached native startup: %v", err)
			}
		})
	}
	f.validatedTemplate.VolumeSlots = 2
	drive.Slot = 1 // slot zero was detached while the application was running
	ctx := WithVolumeDrives(t.Context(), []FCVolumeDrive{drive})
	mounts := 0
	next := f.w.client.Transport
	f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != guestvolume.MountPath {
			return next.RoundTrip(r)
		}
		defer r.Body.Close()
		req, err := decodeFCGuestVolumeRequest(r, i.AccessToken)
		fcMust(t, err)
		if want := (guestvolume.Request{Device: "/dev/vdc", MountPath: "/workspace"}); req != want {
			t.Fatalf("startup volume mount = %+v, want %+v", req, want)
		}
		mounts++
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})
	f.SetGuestVolumeMounts(true)
	_, err := f.Provision(ctx, i, core.Storage{})
	fcMust(t, err)
	if driver.input.VolumeSlots != 2 || !reflect.DeepEqual(driver.input.VolumePaths, []string{firecracker.JailVolumePlaceholder(0), drive.HostPath}) || mounts != 1 {
		t.Fatalf("startup drives = (%d, %v), mounts = %d", driver.input.VolumeSlots, driver.input.VolumePaths, mounts)
	}
	fcMust(t, f.Remove(t.Context(), i))

	f.SetGuestVolumeMounts(false)
	_, err = f.Provision(ctx, i, core.Storage{})
	fcMust(t, err)
	if mounts != 1 {
		t.Fatalf("guest mount ran while disabled: %d", mounts)
	}
}

func TestFCReadOnlyVolumeContinuations(t *testing.T) {
	f, cycle, i := fcCycleFixture(t)
	f.validatedTemplate.VolumeSlots = 2
	f.SetGuestVolumeMounts(true)
	drive := FCVolumeDrive{VolumeID: "cache", HostPath: "/images/cache", Slot: 1, ReadOnly: true}
	ctx := WithVolumeDrives(t.Context(), []FCVolumeDrive{drive})
	mounts := 0
	next := f.w.client.Transport
	f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != guestvolume.MountPath {
			return next.RoundTrip(r)
		}
		defer r.Body.Close()
		req, err := decodeFCGuestVolumeRequest(r, i.AccessToken)
		fcMust(t, err)
		want := guestvolume.Request{Device: "/dev/vdc", MountPath: "/workspace", ReadOnly: true, ResumeExisting: mounts != 0}
		if req != want {
			t.Fatalf("mount %d = %+v, want %+v", mounts+1, req, want)
		}
		mounts++
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})
	check := func(wantMounts int) {
		t.Helper()
		if !reflect.DeepEqual(cycle.input.VolumePaths, []string{firecracker.JailVolumePlaceholder(0), drive.HostPath}) || mounts != wantMounts {
			t.Fatalf("lost sparse read-only drive: paths %v, guest mounts %d", cycle.input.VolumePaths, mounts)
		}
	}
	fcMust(t, f.Remove(ctx, i))
	_, err := f.Provision(ctx, i, core.Storage{})
	fcMust(t, err)
	check(1)
	snap, intent := fcHibernate(t, f, i, "sleep")
	fcMust(t, f.RestoreSuspended(ctx, i, core.Storage{}, snap, intent))
	check(2)
	step := fcCycleSnapshot(i, "step")
	_, _, err = f.CaptureStepInPlace(ctx, i, step.ID)
	fcMust(t, err)
	fcMust(t, f.RestoreStepInPlace(ctx, i, core.Storage{}, step))
	check(3)
}

func TestFCMemoryForkVolumeMountModes(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mode        VolumeMountMode
		guestMounts bool
		withDrives  bool
		oldGuest    bool
	}{
		{name: "new-drives", guestMounts: true, withDrives: true},
		{name: "adopted-drives", mode: MountRequireExisting, guestMounts: true, withDrives: true},
		{name: "old-guest-rejects-strict", mode: MountRequireExisting, guestMounts: true, withDrives: true, oldGuest: true},
		{name: "strict-with-mounting-disabled", mode: MountRequireExisting, withDrives: true},
		{name: "strict-with-no-drives", mode: MountRequireExisting, guestMounts: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, i := fcCycleFixture(t)
			f.validatedTemplate.VolumeSlots = 2
			snap, _ := fcHibernate(t, f, i, "sleep")
			f.SetGuestVolumeMounts(tc.guestMounts)
			i.AccessToken = strings.Repeat("b", 64)
			drive := FCVolumeDrive{VolumeID: "cache", HostPath: "/images/cache", Slot: 1, ReadOnly: true, SizeBytes: 8 << 20}
			ctx := WithVolumeMountMode(t.Context(), tc.mode)
			if tc.withDrives {
				ctx = WithVolumeDrives(ctx, []FCVolumeDrive{drive})
			}
			var mounts, thaws int
			next := f.w.client.Transport
			f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case guestvolume.MountPath:
					mounts++
					defer r.Body.Close()
					req, err := decodeFCGuestVolumeRequest(r, snap.AccessToken)
					fcMust(t, err)
					want := guestvolume.Request{Device: "/dev/vdc", MountPath: "/workspace", ReadOnly: true, SizeBytes: drive.SizeBytes, RequireExisting: tc.mode == MountRequireExisting}
					if req != want {
						t.Fatalf("memory fork request = %+v; want %+v", req, want)
					}
					status := http.StatusNoContent
					if tc.oldGuest {
						status = http.StatusBadRequest
					}
					return &http.Response{StatusCode: status, Body: http.NoBody}, nil
				case "/unfreeze":
					thaws++
				}
				return next.RoundTrip(r)
			})
			_, err := f.Restore(ctx, i, core.Storage{}, snap)
			switch {
			case !tc.guestMounts || !tc.withDrives:
				var startup *StartupError
				if !errors.As(err, &startup) || startup.NativeStarted() || mounts != 0 || thaws != 0 {
					t.Fatalf("unsafe strict setup reached native or guest: mounts=%d thaws=%d error=%v", mounts, thaws, err)
				}
			case tc.oldGuest:
				var startup *StartupError
				if !errors.As(err, &startup) || !startup.CleanupComplete() ||
					!errors.Is(err, fcGuestVolumeStatus(http.StatusBadRequest)) || mounts != 1 || thaws != 0 {
					t.Fatalf("old guest rejection was bypassed: mounts=%d thaws=%d error=%v", mounts, thaws, err)
				}
				fcMust(t, f.ProveInstanceAbsent(ctx, i.ID))
			default:
				if err != nil || mounts != 1 || thaws != 1 {
					t.Fatalf("memory fork mounts=%d thaws=%d error=%v", mounts, thaws, err)
				}
				fcMust(t, f.Remove(ctx, i))
			}
		})
	}
}

func TestFCSharedDriveSurvivesTemplateAndSnapshotRemoval(t *testing.T) {
	ctx := t.Context()
	f, cycle, i := fcCycleFixture(t)
	fcMust(t, f.Remove(ctx, i))
	store, err := templatebuild.OpenBaseStore(t.TempDir())
	fcMust(t, err)
	source := filepath.Join(t.TempDir(), "base.ext4")
	fcMust(t, os.WriteFile(source, make([]byte, 4096), 0600))
	rec, err := store.AcquireBase(ctx, source)
	fcMust(t, err)
	path, err := store.Path(rec.ID)
	fcMust(t, err)
	f.BaseStore, f.validatedTemplate.BaseImageSHA256 = store, rec.ID
	fcMust(t, store.PinTemplate(rec.ID, i.TemplateID))
	_, err = f.Provision(ctx, i, core.Storage{})
	fcMust(t, err)
	checkDrive := func() {
		t.Helper()
		if !reflect.DeepEqual(cycle.input.ReadOnlyDrives, []string{path}) || len(cycle.input.VolumePaths) != 0 {
			t.Fatal("shared base was not restored as ro0")
		}
	}
	checkDrive()
	s := fcCycleSnapshot(i, "with-base")
	_, err = f.Capture(ctx, i, s.ID)
	fcMust(t, err)
	fcMust(t, f.Remove(ctx, i))
	fcMust(t, store.UnpinTemplate(rec.ID, i.TemplateID))
	checkGC := func(want int) {
		t.Helper()
		removed, err := store.GCUnreferencedBases(ctx)
		fcMust(t, err)
		if len(removed) != want {
			t.Fatalf("GC removed %v; want %d images", removed, want)
		}
	}
	checkGC(0)
	i.ID, i.AccessToken = "from-base", strings.Repeat("b", 64)
	_, err = f.Restore(ctx, i, core.Storage{}, s)
	fcMust(t, err)
	checkDrive()
	fcMust(t, f.RemoveSnapshot(ctx, s))
	checkGC(0)
	fcMust(t, f.Remove(ctx, i))
	checkGC(1)
	_, err = f.Provision(ctx, i, core.Storage{})
	if err == nil || cycle.process != nil {
		t.Fatal("missing ro0 was silently dropped")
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
		want.Slot = i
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
		{"root host path", func(d *FCVolumeDrive) { d.HostPath = "/" }},
		{"placeholder is not an image", func(d *FCVolumeDrive) { d.HostPath = "/volumes/vol0" }},
		{"noncanonical host path", func(d *FCVolumeDrive) { d.HostPath = "/images/../vol" }},
		{"host path with NUL", func(d *FCVolumeDrive) { d.HostPath = "/images/bad\x00vol" }},
		{"wrong drive ID", func(d *FCVolumeDrive) { d.DriveID = "vol1" }},
		{"wrong device", func(d *FCVolumeDrive) { d.GuestDev = "/dev/vda" }},
		{"negative slot", func(d *FCVolumeDrive) { d.Slot = -1 }},
		{"slot out of bounds", func(d *FCVolumeDrive) { d.Slot = volumes.MaxVolumesPerSandbox }},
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

func TestFCSparseVolumeDrives(t *testing.T) {
	first := FCVolumeDrive{VolumeID: "first", HostPath: "/images/first", MountPath: "/data/first"}
	second := FCVolumeDrive{VolumeID: "second", HostPath: "/images/second", MountPath: "/data/second"}
	secondSlot := second
	secondSlot.Slot, secondSlot.DriveID, secondSlot.GuestDev = 1, "vol1", "/dev/vdc"
	last := FCVolumeDrive{Slot: 7, VolumeID: "last", HostPath: "/images/last", MountPath: "/data/last"}
	for _, tc := range []struct {
		name       string
		drives     []FCVolumeDrive
		wantSlots  []int
		wantIDs    []string
		wantPaths  []string
		maxSlots   int
		invalid    bool
		invalidMap bool
	}{
		{name: "implicit dense", drives: []FCVolumeDrive{first, second}, wantSlots: []int{0, 1}, wantIDs: []string{"first", "second"},
			wantPaths: []string{first.HostPath, second.HostPath}, maxSlots: 2},
		{name: "slot one alone", drives: []FCVolumeDrive{secondSlot}, wantSlots: []int{1}, wantIDs: []string{"second"},
			wantPaths: []string{firecracker.JailVolumePlaceholder(0), second.HostPath}, maxSlots: 2},
		{name: "unsorted sparse", drives: []FCVolumeDrive{last, secondSlot}, wantSlots: []int{1, 7}, wantIDs: []string{"second", "last"},
			wantPaths: []string{firecracker.JailVolumePlaceholder(0), second.HostPath, firecracker.JailVolumePlaceholder(2),
				firecracker.JailVolumePlaceholder(3), firecracker.JailVolumePlaceholder(4), firecracker.JailVolumePlaceholder(5),
				firecracker.JailVolumePlaceholder(6), last.HostPath}, maxSlots: 8},
		{name: "slot outside template", drives: []FCVolumeDrive{secondSlot}, wantSlots: []int{1}, wantIDs: []string{"second"}, maxSlots: 1, invalidMap: true},
		{name: "explicit and implicit collision", drives: []FCVolumeDrive{secondSlot, first}, invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			drives, err := ValidateFCVolumeDrives(tc.drives)
			if tc.invalid {
				if !errors.Is(err, volumes.ErrInvalidInput) {
					t.Fatalf("got %v, want invalid input", err)
				}
				return
			}
			fcMust(t, err)
			if len(drives) != len(tc.wantSlots) {
				t.Fatalf("unexpected drives: %+v", drives)
			}
			for n, d := range drives {
				slot := tc.wantSlots[n]
				if d.Slot != slot || d.VolumeID != tc.wantIDs[n] || d.DriveID != fmt.Sprintf("vol%d", slot) || d.GuestDev != fmt.Sprintf("/dev/vd%c", 'b'+slot) {
					t.Fatalf("drive %d: %+v", n, d)
				}
			}
			paths, err := fcVolumePaths(drives, tc.maxSlots)
			if (err != nil) != tc.invalidMap || !reflect.DeepEqual(paths, tc.wantPaths) {
				t.Fatalf("got paths %v, %v; want %v (error %v)", paths, err, tc.wantPaths, tc.invalidMap)
			}
		})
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

func TestFCSupportsVolumeDrives(t *testing.T) {
	f, _, _ := fcCycleFixture(t)
	f.template = f.w.config.TemplateDir
	if f.SupportsVolumeDrives("legacy", 1, false) {
		t.Fatal("legacy snapshot advertises volume slots")
	}
	f.validatedTemplate.VolumeSlots = 1
	if !f.SupportsVolumeDrives("legacy", 1, false) || f.SupportsVolumeDrives("legacy", 2, false) || !f.SupportsVolumeDrives("legacy", 1, true) {
		t.Fatal("single-template drive limits not enforced")
	}
	f.w.config.Templates = []TemplateConfig{{ID: "static"}}
	static, dynamic := fcValidatedTemplate{manifest: f.validatedTemplate}, fcValidatedTemplate{manifest: f.validatedTemplate}
	dynamic.manifest.VolumeSlots = 2
	f.templates = map[string]fcValidatedTemplate{"static": static}
	f.dynamicTemplates = map[string]fcValidatedTemplate{"dynamic": dynamic}
	if f.SupportsVolumeDrives("unknown", 1, false) || f.SupportsVolumeDrives("static", 2, false) ||
		!f.SupportsVolumeDrives("dynamic", 2, false) || f.SupportsVolumeDrives("dynamic", -1, false) ||
		!f.SupportsVolumeDrives("dynamic", 2, true) || f.SupportsVolumeDrives("dynamic", 3, true) {
		t.Fatal("registered template drive limits not enforced")
	}
}

func decodeFCGuestVolumeRequest(r *http.Request, token string) (guestvolume.Request, error) {
	var req guestvolume.Request
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" ||
		r.Header.Get("X-Access-Token") != token || r.Body == nil {
		return req, fmt.Errorf("invalid or unauthenticated volume request: %s %s", r.Method, r.URL.Path)
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return req, errors.New("unexpected trailing volume request body")
	}
	return req, nil
}

func fcGuestVolumeFixture(t *testing.T, respond func(*http.Request, guestvolume.Request) int) (*Firecracker, core.Instance) {
	t.Helper()
	i := core.Instance{ID: "sandbox", AccessToken: "volume-access-token", Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24983}}}
	tr := suspensionTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != guestvolume.MountPath && r.URL.Path != guestvolume.UnmountPath && r.URL.Path != guestvolume.SyncPath {
			t.Fatalf("unexpected guest request: %s %s", r.Method, r.URL.Path)
		}
		req, err := decodeFCGuestVolumeRequest(r, i.AccessToken)
		fcMust(t, err)
		defer r.Body.Close()
		return &http.Response{StatusCode: respond(r, req), Body: http.NoBody}, nil
	})
	f := &Firecracker{mountGuestVolumes: true, w: &Worker{config: Config{OperationTimeoutSeconds: 5}, client: &http.Client{Transport: tr}}}
	f.template, f.validatedTemplate.VolumeSlots = "/template", 2
	return f, i
}

func TestFCGuestVolumeDrives(t *testing.T) {
	const special = "/data/a'$(touch${IFS}bad);*"
	drives := []FCVolumeDrive{
		{Slot: 3, VolumeID: "three", HostPath: "/images/three", MountPath: "/mnt/third", SizeBytes: 32 << 20},
		{Slot: 1, VolumeID: "first", HostPath: "/images/first", SizeBytes: 16 << 20, FenceToken: 123},
		{Slot: 2, VolumeID: "two", HostPath: "/images/two", MountPath: special, ReadOnly: true},
	}
	first := guestvolume.Request{Device: "/dev/vdc", MountPath: "/workspace", SizeBytes: 16 << 20}
	second := guestvolume.Request{Device: "/dev/vdd", MountPath: special, ReadOnly: true}
	third := guestvolume.Request{Device: "/dev/vde", MountPath: "/mnt/third", SizeBytes: 32 << 20}
	type call struct {
		path string
		req  guestvolume.Request
	}
	for _, tc := range []struct {
		name           string
		unmount        bool
		mode           VolumeMountMode
		readOnlyStatus int
		wantErr        string
		want           []call
	}{
		{name: "fresh mount in slot order", readOnlyStatus: http.StatusNoContent, want: []call{
			{guestvolume.MountPath, first}, {guestvolume.MountPath, second}, {guestvolume.MountPath, third},
		}},
		{name: "mount stops after rejection", readOnlyStatus: http.StatusUnprocessableEntity, wantErr: "HTTP 422", want: []call{
			{guestvolume.MountPath, first}, {guestvolume.MountPath, second},
		}},
		{name: "resume carries existing mount intent", mode: MountResumeExisting, readOnlyStatus: http.StatusNoContent, want: []call{
			{guestvolume.MountPath, first}, {guestvolume.MountPath, second}, {guestvolume.MountPath, third},
		}},
		{name: "strict verification in slot order", mode: MountRequireExisting, readOnlyStatus: http.StatusNoContent, want: []call{
			{guestvolume.MountPath, first}, {guestvolume.MountPath, second}, {guestvolume.MountPath, third},
		}},
		{name: "strict verification never retries without flag", mode: MountRequireExisting, readOnlyStatus: http.StatusBadRequest, wantErr: "HTTP 400", want: []call{
			{guestvolume.MountPath, first}, {guestvolume.MountPath, second},
		}},
		{name: "unmount continues in reverse after busy", unmount: true, readOnlyStatus: http.StatusConflict, wantErr: "HTTP 409", want: []call{
			{guestvolume.UnmountPath, third}, {guestvolume.UnmountPath, second}, {guestvolume.UnmountPath, first},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []call
			f, i := fcGuestVolumeFixture(t, func(r *http.Request, req guestvolume.Request) int {
				calls = append(calls, call{r.URL.Path, req})
				if req.ReadOnly {
					return tc.readOnlyStatus
				}
				return http.StatusNoContent
			})
			var err error
			if tc.unmount {
				err = f.UnmountGuestVolumeDrives(t.Context(), i, drives)
				fcMust(t, f.UnmountGuestVolumeDrives(t.Context(), i, nil))
				f.SetGuestVolumeMounts(false)
				fcMust(t, f.UnmountGuestVolumeDrives(t.Context(), i, drives))
			} else {
				err = f.MountGuestVolumeDrives(t.Context(), i, drives, tc.mode)
				fcMust(t, f.MountGuestVolumeDrives(t.Context(), i, nil, tc.mode))
			}
			for j := range tc.want {
				tc.want[j].req.ResumeExisting = tc.mode == MountResumeExisting
				tc.want[j].req.RequireExisting = tc.mode == MountRequireExisting
			}
			if (err != nil) != (tc.wantErr != "") || err != nil && !strings.Contains(err.Error(), tc.wantErr) ||
				!reflect.DeepEqual(calls, tc.want) {
				t.Fatalf("guest calls = %+v, error = %v; want %+v, %q", calls, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestFCGuestVolumeSyncOnly(t *testing.T) {
	var calls []guestvolume.Request
	f, i := fcGuestVolumeFixture(t, func(r *http.Request, req guestvolume.Request) int {
		if r.URL.Path != guestvolume.SyncPath {
			t.Fatal("sync-only operation changed a guest mount")
		}
		calls = append(calls, req)
		return http.StatusNoContent
	})
	drives := []FCVolumeDrive{
		{VolumeID: "one", HostPath: "/images/one", MountPath: "/data"},
		{VolumeID: "two", HostPath: "/images/two", MountPath: "/workspace", ReadOnly: true},
	}
	fcMust(t, f.SyncGuestVolumeDrives(t.Context(), i, drives))
	fcMust(t, f.SyncGuestVolumeDrives(t.Context(), i, nil))
	f.SetGuestVolumeMounts(false)
	fcMust(t, f.SyncGuestVolumeDrives(t.Context(), i, drives))
	want := []guestvolume.Request{{Device: "/dev/vdc", MountPath: "/workspace", ReadOnly: true}, {Device: "/dev/vdb", MountPath: "/data"}}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("sync requests: %+v, want %+v", calls, want)
	}
}

type fcLiveVolumeTestDriver struct {
	fcDriver
	attach func(context.Context, string, int, string, bool) error
	detach func(context.Context, string, int) error
}

func (d *fcLiveVolumeTestDriver) AttachVolume(ctx context.Context, id string, slot int, hostPath string, readOnly bool) error {
	return d.attach(ctx, id, slot, hostPath, readOnly)
}

func (d *fcLiveVolumeTestDriver) DetachVolume(ctx context.Context, id string, slot int) error {
	return d.detach(ctx, id, slot)
}

func TestFCSupportsLiveVolumeAttach(t *testing.T) {
	f := &Firecracker{w: &Worker{}, template: "/template"}
	f.validatedTemplate.VolumeSlots = 2
	check := func(id string, slots int) {
		t.Helper()
		if got, ok := f.SupportsLiveVolumeAttach(id); got != slots || ok != (slots > 0) {
			t.Fatalf("template %q: got (%d, %v), want (%d, %v)", id, got, ok, slots, slots > 0)
		}
	}
	check("legacy", 0)
	f.driver = &fcLiveVolumeTestDriver{}
	check("legacy", 2)
	f.w.config.Templates = []TemplateConfig{{ID: "static"}, {ID: "without-slots"}}
	f.templates = map[string]fcValidatedTemplate{"static": {manifest: f.validatedTemplate}, "without-slots": {}}
	f.validatedTemplate.VolumeSlots = 3
	f.dynamicTemplates = map[string]fcValidatedTemplate{"dynamic": {manifest: f.validatedTemplate}}
	check("static", 2)
	check("dynamic", 3)
	check("without-slots", 0)
	check("unknown", 0)
}

func TestFCLiveVolumeRejectsInvalidBeforeDispatch(t *testing.T) {
	f, i := fcGuestVolumeFixture(t, func(*http.Request, guestvolume.Request) int {
		t.Fatal("invalid request reached guest")
		return http.StatusInternalServerError
	})
	f.driver = &fcLiveVolumeTestDriver{
		attach: func(context.Context, string, int, string, bool) error {
			t.Fatal("invalid request reached host attach")
			return nil
		},
		detach: func(context.Context, string, int) error {
			t.Fatal("invalid request reached host detach")
			return nil
		},
	}
	f.template, f.validatedTemplate.VolumeSlots = "/template", 1
	for _, run := range []func(context.Context, core.Instance, FCVolumeDrive) error{f.AttachLiveVolume, f.DetachLiveVolume} {
		for _, drive := range []FCVolumeDrive{
			{VolumeID: "disk", HostPath: "relative"},
			{VolumeID: "disk", HostPath: "/images/disk", MountPath: "/dev/bad"},
			{VolumeID: "disk", HostPath: "/images/disk", GuestDev: "/dev/vda"},
			{Slot: 1, VolumeID: "disk", HostPath: "/images/disk"},
		} {
			if err := run(t.Context(), i, drive); !errors.Is(err, volumes.ErrInvalidInput) {
				t.Errorf("drive %+v: got %v, want invalid input", drive, err)
			}
		}
		bad := i
		bad.ID = "../bad"
		if err := run(t.Context(), bad, FCVolumeDrive{VolumeID: "disk", HostPath: "/images/disk"}); !errors.Is(err, volumes.ErrInvalidInput) {
			t.Errorf("sandbox ID %q: got %v, want invalid input", bad.ID, err)
		}
	}
}

func TestFCAttachLiveVolume(t *testing.T) {
	hostErr := errors.New("host command failed")
	for _, tc := range []struct {
		name, calls                     string
		attachErr, rollbackErr, wantErr error
		mountStatus, unmountStatus      int
		cancel, uncertain               bool
	}{
		{name: "host fails", calls: "attach ", attachErr: hostErr, wantErr: hostErr},
		{name: "unconfirmed host rollback", calls: "attach ", attachErr: firecracker.ErrVolumeChangeUnknown, wantErr: firecracker.ErrVolumeChangeUnknown, uncertain: true},
		{name: "mounted", calls: "attach mount ", mountStatus: http.StatusNoContent},
		{name: "422 certifies rollback", calls: "attach mount placeholder ", mountStatus: http.StatusUnprocessableEntity},
		{name: "placeholder restore fails", calls: "attach mount placeholder ", mountStatus: http.StatusUnprocessableEntity, rollbackErr: hostErr, wantErr: hostErr, uncertain: true},
		{name: "200 is not a mount ACK", calls: "attach mount unmount placeholder ", mountStatus: http.StatusOK, unmountStatus: http.StatusNoContent},
		{name: "401 is not a rollback certificate", calls: "attach mount unmount ", mountStatus: http.StatusUnauthorized, unmountStatus: http.StatusUnauthorized, uncertain: true},
		{name: "old guest retains custody", calls: "attach mount unmount ", mountStatus: http.StatusNotFound, unmountStatus: http.StatusNotFound, uncertain: true},
		{name: "guest error requires proof", calls: "attach mount unmount placeholder ", mountStatus: http.StatusInternalServerError, unmountStatus: http.StatusNoContent},
		{name: "request canceled after attach", calls: "attach unmount placeholder ", unmountStatus: http.StatusNoContent, cancel: true, wantErr: context.Canceled},
		{name: "canceled attach cannot prove unmount", calls: "attach unmount ", unmountStatus: http.StatusConflict, cancel: true, wantErr: context.Canceled, uncertain: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls strings.Builder
			f, i := fcGuestVolumeFixture(t, func(r *http.Request, req guestvolume.Request) int {
				want := guestvolume.Request{Device: "/dev/vdc", MountPath: "/workspace", ReadOnly: true, SizeBytes: 16 << 20}
				if req != want {
					t.Fatalf("guest request = %+v, want %+v", req, want)
				}
				if r.URL.Path == guestvolume.MountPath {
					calls.WriteString("mount ")
					return tc.mountStatus
				}
				calls.WriteString("unmount ")
				return tc.unmountStatus
			})
			f.driver = &fcLiveVolumeTestDriver{
				attach: func(_ context.Context, id string, slot int, path string, ro bool) error {
					calls.WriteString("attach ")
					if id != i.ID || slot != 1 || path != "/images/disk" || !ro {
						t.Fatalf("attach got (%s, %d, %s, %v)", id, slot, path, ro)
					}
					if tc.cancel {
						cancel()
					}
					return tc.attachErr
				},
				detach: func(ctx context.Context, id string, slot int) error {
					calls.WriteString("placeholder ")
					_, bounded := ctx.Deadline()
					if id != i.ID || slot != 1 || ctx.Err() != nil || !bounded {
						t.Fatalf("rollback got (%s, %d), context err %v, bounded %v", id, slot, ctx.Err(), bounded)
					}
					return tc.rollbackErr
				},
			}
			err := f.AttachLiveVolume(ctx, i, FCVolumeDrive{Slot: 1, VolumeID: "disk", HostPath: "/images/disk", SizeBytes: 16 << 20, ReadOnly: true})
			statusFailure := tc.mountStatus != 0 && tc.mountStatus != http.StatusNoContent
			if errors.Is(err, ErrLiveVolumeRollback) != tc.uncertain || calls.String() != tc.calls ||
				tc.wantErr != nil && !errors.Is(err, tc.wantErr) ||
				statusFailure && (err == nil || !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", tc.mountStatus))) ||
				!statusFailure && tc.wantErr == nil && err != nil {
				t.Fatalf("got %v and calls %q, want %v and %q", err, calls.String(), tc.wantErr, tc.calls)
			}
			if tc.mountStatus == http.StatusNotFound && !strings.Contains(err.Error(), "update the guest image") {
				t.Fatalf("old guest returned no actionable error: %v", err)
			}
		})
	}
}

func TestFCAliasedLiveVolumeAttachDetachAndRollback(t *testing.T) {
	f, _, i, _ := fcSuspensionFixture(t)
	const nativeID = "sb-22222222222222222222222222222222"
	bindTestAlias(t, f, i.ID, nativeID)
	if got := f.LiveVolumeStageID(nativeID); got != "" {
		t.Fatalf("physical alias admitted as a logical owner: %q", got)
	}
	path := filepath.Join(t.TempDir(), "staged-volumes", f.LiveVolumeStageID(i.ID), "disk-fence-1.ext4")
	f.template, f.validatedTemplate.VolumeSlots = "/template", 2
	var effects []string
	f.driver = &fcLiveVolumeTestDriver{
		attach: func(_ context.Context, id string, slot int, stagedPath string, readOnly bool) error {
			if id != nativeID || slot != 1 || stagedPath != path || filepath.Base(filepath.Dir(stagedPath)) != id || !readOnly {
				t.Fatalf("wrong native attach: %s %d %s %t", id, slot, stagedPath, readOnly)
			}
			effects = append(effects, "attach")
			return nil
		},
		detach: func(_ context.Context, id string, slot int) error {
			if id != nativeID || slot != 1 {
				t.Fatalf("wrong native detach: %s %d", id, slot)
			}
			effects = append(effects, "detach")
			return nil
		},
	}
	mountStatus := http.StatusNoContent
	f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
		req, err := decodeFCGuestVolumeRequest(r, i.AccessToken)
		fcMust(t, err)
		defer r.Body.Close()
		want := guestvolume.Request{Device: "/dev/vdc", MountPath: "/workspace", ReadOnly: true, SizeBytes: 16 << 20}
		if r.URL.Host != testSlotOneEnvd || req != want {
			t.Fatalf("wrong guest volume request: %s %+v", r.URL, req)
		}
		switch r.URL.Path {
		case guestvolume.MountPath:
			effects = append(effects, "mount")
			return &http.Response{StatusCode: mountStatus, Body: http.NoBody}, nil
		case guestvolume.UnmountPath:
			effects = append(effects, "unmount")
			return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
		default:
			t.Fatalf("unexpected guest operation: %s", r.URL.Path)
			return nil, nil
		}
	})

	drive := FCVolumeDrive{Slot: 1, VolumeID: "disk", HostPath: path, SizeBytes: 16 << 20, FenceToken: 1, ReadOnly: true}
	fcMust(t, f.AttachLiveVolume(t.Context(), i, drive))
	fcMust(t, f.DetachLiveVolume(t.Context(), i, drive))
	mountStatus = http.StatusUnprocessableEntity
	err := f.AttachLiveVolume(t.Context(), i, drive)
	if !errors.Is(err, fcGuestVolumeStatus(mountStatus)) || errors.Is(err, ErrLiveVolumeRollback) {
		t.Fatalf("failed attach did not roll back under the native ID: %v", err)
	}
	if want := []string{"attach", "mount", "unmount", "detach", "attach", "mount", "detach"}; !slices.Equal(effects, want) {
		t.Fatalf("volume transition order: %v, want %v", effects, want)
	}
}

func TestFCLiveVolumeLostMountACK(t *testing.T) {
	for _, tc := range []struct {
		name        string
		proofStatus int
		cancel      bool
		disconnect  bool
	}{
		{name: "unmount confirmed", proofStatus: http.StatusNoContent},
		{name: "request canceled after mount", proofStatus: http.StatusNoContent, cancel: true},
		{name: "device busy", proofStatus: http.StatusConflict},
		{name: "proof requires 204", proofStatus: http.StatusOK},
		{name: "unmount ACK lost", proofStatus: http.StatusNoContent, cancel: true, disconnect: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls strings.Builder
			f, i := fcGuestVolumeFixture(t, func(r *http.Request, req guestvolume.Request) int {
				if want := (guestvolume.Request{Device: "/dev/vdc", MountPath: "/data"}); req != want {
					t.Fatalf("wrong rollback device or mount point: %+v", req)
				}
				if r.URL.Path == guestvolume.MountPath {
					calls.WriteString("mount ")
					return http.StatusNoContent
				}
				calls.WriteString("unmount ")
				if _, ok := r.Context().Deadline(); !ok || r.Context().Err() != nil {
					t.Fatal("guest proof did not get a fresh bounded context")
				}
				return tc.proofStatus
			})
			guest := f.w.client.Transport
			f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
				resp, err := guest.RoundTrip(r)
				fcMust(t, err)
				if r.URL.Path == guestvolume.MountPath {
					// The guest completed the mount, but its response never arrived.
					if tc.cancel {
						cancel()
					}
				} else if !tc.disconnect {
					return resp, nil
				}
				resp.Body.Close()
				return nil, io.ErrUnexpectedEOF
			})
			f.driver = &fcLiveVolumeTestDriver{
				attach: func(context.Context, string, int, string, bool) error {
					calls.WriteString("attach ")
					return nil
				},
				detach: func(ctx context.Context, id string, slot int) error {
					if id != i.ID || slot != 1 || ctx.Err() != nil {
						t.Fatal("wrong rollback target or canceled rollback")
					}
					calls.WriteString("placeholder ")
					return nil
				},
			}
			err := f.AttachLiveVolume(ctx, i, FCVolumeDrive{Slot: 1, VolumeID: "work", HostPath: "/images/work", MountPath: "/data"})
			uncertain := tc.proofStatus != http.StatusNoContent || tc.disconnect
			want := "attach mount unmount "
			if !uncertain {
				want += "placeholder "
			}
			if err == nil || errors.Is(err, ErrLiveVolumeRollback) != uncertain || calls.String() != want {
				t.Fatalf("lost mount ACK: %v, calls %q; want uncertain=%v, %q", err, calls.String(), uncertain, want)
			}
		})
	}
}

func TestFCGuestVolumeRejectsRedirect(t *testing.T) {
	f, i := fcGuestVolumeFixture(t, func(r *http.Request, _ guestvolume.Request) int {
		if r.URL.Path != guestvolume.MountPath {
			t.Fatal("redirect forwarded a guest volume request")
		}
		return http.StatusTemporaryRedirect
	})
	guest := f.w.client.Transport
	f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
		resp, err := guest.RoundTrip(r)
		fcMust(t, err)
		resp.Header = http.Header{"Location": {guestvolume.UnmountPath}}
		return resp, nil
	})
	err := f.MountGuestVolumeDrive(t.Context(), i, FCVolumeDrive{VolumeID: "disk", HostPath: "/images/disk"})
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatalf("mount with a redirect returned %v", err)
	}
}

func TestFCDetachLiveVolume(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		transport bool
	}{
		{name: "unmount confirmed", status: http.StatusNoContent},
		{name: "busy filesystem", status: http.StatusConflict},
		{name: "wrong success status", status: http.StatusOK},
		{name: "guest flush failure", status: http.StatusInternalServerError},
		{name: "old guest", status: http.StatusNotFound},
		{name: "transport failed", status: http.StatusNoContent, transport: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls strings.Builder
			f, i := fcGuestVolumeFixture(t, func(r *http.Request, req guestvolume.Request) int {
				calls.WriteString("unmount ")
				want := guestvolume.Request{Device: "/dev/vdc", MountPath: "/workspace", ReadOnly: true, SizeBytes: 16 << 20}
				if r.URL.Path != guestvolume.UnmountPath || req != want {
					t.Fatalf("unexpected unmount request: %s %+v", r.URL.Path, req)
				}
				return tc.status
			})
			if tc.transport {
				guest := f.w.client.Transport
				f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
					resp, err := guest.RoundTrip(r)
					fcMust(t, err)
					resp.Body.Close()
					return nil, io.ErrUnexpectedEOF
				})
			}
			f.driver = &fcLiveVolumeTestDriver{detach: func(_ context.Context, id string, slot int) error {
				calls.WriteString("placeholder ")
				if id != i.ID || slot != 1 {
					t.Fatalf("detach got (%s, %d)", id, slot)
				}
				return nil
			}}
			err := f.DetachLiveVolume(t.Context(), i, FCVolumeDrive{Slot: 1, VolumeID: "disk", HostPath: "/images/disk", ReadOnly: true, SizeBytes: 16 << 20})
			wantCalls := "unmount placeholder "
			var wantErr error
			if tc.status != http.StatusNoContent || tc.transport {
				wantCalls, wantErr = "unmount ", volumes.ErrVolumeBusy
			}
			if !errors.Is(err, wantErr) || calls.String() != wantCalls {
				t.Fatalf("got %v and calls %q, want %v and %q", err, calls.String(), wantErr, wantCalls)
			}
			if tc.status == http.StatusNotFound && !strings.Contains(err.Error(), "update the guest image") {
				t.Fatalf("old guest returned no actionable error: %v", err)
			}
		})
	}
}
