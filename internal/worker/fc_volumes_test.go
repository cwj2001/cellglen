package worker

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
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
		return firecracker.JailConfig{Home: c.Home, Firecracker: c.Firecracker, Kernel: c.Kernel, NodeUID: os.Getuid(), StateDir: c.Home, Slots: 1}, nil
	}
	f, err := NewFirecracker(c, &NodeResources{})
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
		if r.URL.Path == "/process.Process/Start" {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			if strings.Contains(string(body), "mount -- '/dev/vdc' '/workspace'") {
				mounts++
			}
		}
		return next.RoundTrip(r)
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
		if r.URL.Path == "/process.Process/Start" {
			body, err := io.ReadAll(r.Body)
			fcMust(t, err)
			if strings.Contains(string(body), "mount -o ro -- '/dev/vdc' '/workspace'") {
				mounts++
			}
		}
		return next.RoundTrip(r)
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

func fcGuestVolumeFixture(t *testing.T, record func(string)) (*Firecracker, core.Instance) {
	t.Helper()
	return fcGuestVolumeFixtureWithExit(t, func(script string) int {
		record(script)
		return 0
	})
}

func fcGuestVolumeFixtureWithExit(t *testing.T, run func(string) int) (*Firecracker, core.Instance) {
	t.Helper()
	i := core.Instance{ID: "sandbox", AccessToken: "volume-access-token", Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24983}}}
	f := &Firecracker{mountGuestVolumes: true, w: &Worker{client: &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		if r.Method != http.MethodPost || r.URL.Path != "/process.Process/Start" || r.Header.Get("X-Access-Token") != i.AccessToken {
			t.Errorf("unexpected guest request: %s %s headers=%v", r.Method, r.URL, r.Header)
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
		args := request.Process.Args
		if len(args) != 3 || args[0] != "-eu" || args[1] != "-c" {
			t.Fatalf("unexpected guest command: %q", args)
		}
		return guestProcessResponse(run(args[2])), nil
	})}}}
	return f, i
}

func TestFCGuestVolumeDriveCommands(t *testing.T) {
	var scripts []string
	f, i := fcGuestVolumeFixture(t, func(s string) { scripts = append(scripts, s) })
	drives := []FCVolumeDrive{
		{VolumeID: "one", HostPath: "/images/one", SizeBytes: 16 << 20},
		{VolumeID: "two", HostPath: "/images/two", MountPath: "/data/a'$(touch${IFS}bad);*", ReadOnly: true},
		{VolumeID: "three", HostPath: "/images/three", MountPath: "/mnt/absent"},
	}
	fcMust(t, f.MountGuestVolumeDrives(t.Context(), i, drives, false))
	for _, command := range []func(context.Context, core.Instance, []FCVolumeDrive) error{f.UnmountGuestVolumeDrives, f.SyncGuestVolumeDrives} {
		fcMust(t, command(t.Context(), i, drives))
		fcMust(t, command(t.Context(), i, nil))
		f.SetGuestVolumeMounts(false)
		fcMust(t, command(t.Context(), i, drives))
		f.SetGuestVolumeMounts(true)
	}
	if len(scripts) != 3 {
		t.Fatalf("got %d guest calls, want 3", len(scripts))
	}

	const quotedPath = `'/data/a'"'"'$(touch${IFS}bad);*'`
	rest := scripts[0]
	for _, part := range []string{
		"cg_prep_vol '/dev/vdb' '/sys/block/vdb/size' 32768 --setrw",
		"mkdir -p -- '/workspace'", "mount -- '/dev/vdb' '/workspace'",
		"cg_prep_vol '/dev/vdc' '/sys/block/vdc/size' 0 --setro",
		"mkdir -p -- " + quotedPath, "mount -o ro -- '/dev/vdc' " + quotedPath,
	} {
		var ok bool
		if _, rest, ok = strings.Cut(rest, part); !ok {
			t.Fatalf("missing or out of order %q in:\n%s", part, scripts[0])
		}
	}

	// The read-only disk is busy and trim is unavailable. Neither should
	// prevent unmounting the writable disk. Only field five identifies a mount.
	dir := t.TempDir()
	info := "1 0 8:1 / /workspace rw - ext4 /dev/vdb rw\n" +
		"2 0 8:2 / " + drives[1].MountPath + " ro - ext4 /dev/vdc ro\n" +
		"3 0 8:3 /mnt/absent /mnt/absent\\040copy rw - ext4 /dev/vdd rw\n"
	fcMust(t, os.WriteFile(dir+"/mountinfo", []byte(info), 0600))
	const tools = `sync() { echo sync; }
fstrim() { echo "fstrim $*"; echo unsupported >&2; return 1; }
umount() { echo "umount $*"; [ "$2" = /workspace ]; }
`
	for _, tc := range []struct {
		script, want string
		fail         bool
	}{
		{scripts[1], "sync\numount -- " + drives[1].MountPath + "\nfstrim -- /workspace\numount -- /workspace\n", true},
		{scripts[2], "sync\nfstrim -- /workspace\n", false},
	} {
		script := tools + strings.ReplaceAll(tc.script, "/proc/self/mountinfo", "mountinfo")
		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-eu", "-c", script)
		cmd.Dir, cmd.Env = dir, []string{}
		out, err := cmd.CombinedOutput()
		if (err != nil) != tc.fail || string(out) != tc.want {
			t.Fatalf("guest quiesce: %v, output %q, want %q\n%s", err, out, tc.want, tc.script)
		}
	}
}

func TestFCGuestVolumeMount(t *testing.T) {
	const match = "1 0 8:1 / /workspace rw shared:1 master:2 - ext4 /dev/vdb rw\n"
	const swapped = "2 0 8:2 / /workspace rw shared:3 - ext4 /dev/vdc rw\n"
	const other = "3 0 8:3 /workspace /other rw - ext4 /dev/vdc rw\n"
	const tmpfs = "4 1 0:4 / /workspace rw - tmpfs tmpfs rw\n"
	const tools = `cg_prep_vol() { echo "prep $*"; }
mkdir() { echo "mkdir $*"; }
mount() { echo "mount $*"; }
`
	const mounted = "prep /dev/vdb /sys/block/vdb/size 32768 --setrw\nmkdir -p -- /workspace\nmount -- /dev/vdb /workspace\n"
	const wrongDev = "/workspace: mounted from /dev/vdc, expected /dev/vdb\n"
	drives := []FCVolumeDrive{{VolumeID: "one", HostPath: "/images/one", SizeBytes: 16 << 20}}
	for _, tc := range []struct {
		name                string
		resume              bool
		info, want, wantErr string
	}{
		{"fresh ignores existing mount", false, match, mounted, ""},
		{"resume matching", true, match, "", ""},
		{"resume missing", true, other, mounted, ""},
		{"resume swapped", true, swapped, "", wrongDev},
		{"resume overmounted", true, match + swapped, "", wrongDev},
		{"resume tmpfs", true, tmpfs, "", "/workspace: mounted from tmpfs, expected /dev/vdb\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var script string
			f, i := fcGuestVolumeFixture(t, func(s string) { script = s })
			fcMust(t, f.MountGuestVolumeDrives(t.Context(), i, drives, tc.resume))
			dir := t.TempDir()
			fcMust(t, os.WriteFile(dir+"/mountinfo", []byte(tc.info), 0600))
			path := "mountinfo"
			if !tc.resume {
				path = `$(echo consulted-mountinfo >&2; echo mountinfo)`
			}
			script = strings.Replace(script, fcVolumeMountSetup, fcVolumeMountSetup+tools, 1)
			script = strings.ReplaceAll(script, "/proc/self/mountinfo", path)
			cmd := exec.CommandContext(t.Context(), "/bin/sh", "-eu", "-c", script)
			var stderr strings.Builder
			cmd.Dir, cmd.Env, cmd.Stderr = dir, []string{}, &stderr
			out, err := cmd.Output()
			if (err != nil) != (tc.wantErr != "") || string(out) != tc.want || stderr.String() != tc.wantErr {
				t.Fatalf("mount: %v, stdout %q, stderr %q; want %q, %q", err, out, stderr.String(), tc.want, tc.wantErr)
			}
		})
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
	f, i := fcGuestVolumeFixture(t, func(string) { t.Fatal("invalid request reached guest") })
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
		exit                            int
		cancel                          bool
	}{
		{name: "host fails", calls: "attach ", attachErr: hostErr, wantErr: hostErr},
		{name: "unconfirmed host rollback", calls: "attach ", attachErr: firecracker.ErrVolumeChangeUnknown, wantErr: firecracker.ErrVolumeChangeUnknown},
		{name: "mounted", calls: "attach mount "},
		{name: "mount fails", calls: "attach mount rollback ", exit: 1, wantErr: fcProcessExit(1)},
		{name: "rollback fails", calls: "attach mount rollback ", exit: 1, wantErr: fcProcessExit(1), rollbackErr: hostErr},
		{name: "request canceled after attach", calls: "attach rollback ", cancel: true, wantErr: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls strings.Builder
			f, i := fcGuestVolumeFixtureWithExit(t, func(script string) int {
				calls.WriteString("mount ")
				if !strings.Contains(script, "cg_prep_vol '/dev/vdc' '/sys/block/vdc/size' 32768 --setro\n"+
					"    mkdir -p -- '/workspace'\n    mount -o ro -- '/dev/vdc' '/workspace'") {
					t.Fatalf("unexpected guest mount:\n%s", script)
				}
				return tc.exit
			})
			f.template, f.validatedTemplate.VolumeSlots, f.w.config.OperationTimeoutSeconds = "/template", 2, 5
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
					calls.WriteString("rollback ")
					_, bounded := ctx.Deadline()
					if id != i.ID || slot != 1 || ctx.Err() != nil || !bounded {
						t.Fatalf("rollback got (%s, %d), context err %v, bounded %v", id, slot, ctx.Err(), bounded)
					}
					return tc.rollbackErr
				},
			}
			err := f.AttachLiveVolume(ctx, i, FCVolumeDrive{Slot: 1, VolumeID: "disk", HostPath: "/images/disk", SizeBytes: 16 << 20, ReadOnly: true})
			uncertain := tc.rollbackErr != nil || errors.Is(tc.attachErr, firecracker.ErrVolumeChangeUnknown)
			if !errors.Is(err, tc.wantErr) || errors.Is(err, ErrLiveVolumeRollback) != uncertain ||
				tc.rollbackErr != nil && !errors.Is(err, tc.rollbackErr) || calls.String() != tc.calls {
				t.Fatalf("got %v and calls %q, want %v and %q", err, calls.String(), tc.wantErr, tc.calls)
			}
		})
	}
}

func TestFCLiveVolumeLostMountACK(t *testing.T) {
	for _, tc := range []struct {
		name       string
		proofExit  int
		cancel     bool
		disconnect bool
	}{
		{name: "unmount confirmed"},
		{name: "request canceled after mount", cancel: true},
		{name: "device busy", proofExit: 1},
		{name: "unmount ACK lost", cancel: true, disconnect: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls strings.Builder
			f, i := fcGuestVolumeFixtureWithExit(t, func(script string) int {
				if strings.Contains(script, "mount -- '/dev/vdc' '/data'") {
					calls.WriteString("mount ")
					return 0
				}
				if !strings.Contains(script, "cg_volume_mounted '/data' '/sys/block/vdc/dev'") || !strings.Contains(script, "umount -- '/data'") {
					t.Fatalf("did not check the attached device and mount: %s", script)
				}
				calls.WriteString("unmount ")
				return tc.proofExit
			})
			f.template, f.validatedTemplate.VolumeSlots, f.w.config.OperationTimeoutSeconds = "/template", 2, 5
			guest := f.w.client.Transport
			first := true
			f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
				resp, err := guest.RoundTrip(r)
				fcMust(t, err)
				if first {
					// The guest completed the mount, but its response never arrived.
					first = false
					if tc.cancel {
						cancel()
					}
				} else {
					if _, ok := r.Context().Deadline(); !ok || r.Context().Err() != nil {
						t.Fatal("guest proof did not get a fresh bounded context")
					}
					if !tc.disconnect {
						return resp, nil
					}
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
			uncertain := tc.proofExit != 0 || tc.disconnect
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

func TestFCMountGuestVolumeDrive(t *testing.T) {
	const prep = "prep /dev/vdc /sys/block/vdc/size 32768 --setro\n"
	const mounted = prep + "mkdir -p -- /workspace\nmount -o ro -- /dev/vdc /workspace\n"
	for _, tc := range []struct {
		name, mountinfo, want string
		prepFail, wantFail    bool
	}{
		{name: "mounts sparse device", mountinfo: "1 0 8:1 / /other rw - ext4 /dev/vdb rw\n", want: mounted},
		{name: "occupied mount", mountinfo: "1 0 8:1 / /workspace rw - ext4 /dev/vdb rw\n", wantFail: true},
		{name: "prep fails before mount", want: prep, prepFail: true, wantFail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var script string
			f, i := fcGuestVolumeFixture(t, func(s string) { script = s })
			fcMust(t, f.MountGuestVolumeDrive(t.Context(), i, FCVolumeDrive{Slot: 1, VolumeID: "disk", HostPath: "/images/disk", SizeBytes: 16 << 20, ReadOnly: true}))
			dir := t.TempDir()
			fcMust(t, os.WriteFile(filepath.Join(dir, "mountinfo"), []byte(tc.mountinfo), 0600))
			prepStatus := 0
			if tc.prepFail {
				prepStatus = 1
			}
			tools := fmt.Sprintf(`
cg_prep_vol() { echo "prep $*"; return %d; }
mkdir() { echo "mkdir $*"; }
mount() { echo "mount $*"; }
`, prepStatus)
			script = strings.Replace(script, fcVolumeMountSetup, fcVolumeMountSetup+tools, 1)
			cmd := exec.CommandContext(t.Context(), "/bin/sh", "-eu", "-c", strings.ReplaceAll(script, "/proc/self/mountinfo", "mountinfo"))
			cmd.Dir, cmd.Env = dir, []string{}
			out, err := cmd.CombinedOutput()
			if (err != nil) != tc.wantFail || string(out) != tc.want {
				t.Fatalf("mount got %v and %q, want failure %v and %q", err, out, tc.wantFail, tc.want)
			}
		})
	}
}

func TestFCDetachLiveVolume(t *testing.T) {
	const match = "1 0 8:2 / /workspace rw - ext4 /dev/vdc rw\n"
	const wrong = "2 0 8:3 / /workspace rw - ext4 /dev/vdc rw\n"
	const alias = "3 0 8:2 / /data/alias rw - ext4 /dev/vdc rw\n"
	const trimmed = "sync\nfstrim -- /workspace\numount -- /workspace\n"
	for _, tc := range []struct {
		name, info, output       string
		readOnly, busy, syncFail bool
		wantBusy                 bool
	}{
		{name: "ignores trim failure", info: match, output: trimmed},
		{name: "read-only skips trim", info: match, readOnly: true, output: "sync\numount -- /workspace\n"},
		{name: "busy filesystem", info: match, output: trimmed, busy: true, wantBusy: true},
		{name: "wrong device with same source label", info: wrong, output: "sync\n", wantBusy: true},
		{name: "overmounted", info: match + wrong, output: "sync\n", wantBusy: true},
		{name: "still mounted elsewhere", info: match + alias, output: "sync\n", wantBusy: true},
		{name: "sync failure", info: match, output: "sync\n", syncFail: true, wantBusy: true},
		{name: "already unmounted", output: "sync\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls strings.Builder
			f, i := fcGuestVolumeFixtureWithExit(t, func(script string) int {
				calls.WriteString("guest ")
				dir := t.TempDir()
				fcMust(t, os.WriteFile(filepath.Join(dir, "mountinfo"), []byte(tc.info), 0600))
				fcMust(t, os.WriteFile(filepath.Join(dir, "device"), []byte("8:2\n"), 0600))
				status := func(fail bool) int {
					if fail {
						return 1
					}
					return 0
				}
				tools := fmt.Sprintf(`sync() { echo sync; return %d; }
fstrim() { echo "fstrim $*"; return 1; }
umount() { echo "umount $*"; return %d; }
`, status(tc.syncFail), status(tc.busy))
				script = strings.NewReplacer("/proc/self/mountinfo", "mountinfo", "/sys/block/vdc/dev", "device").Replace(script)
				cmd := exec.CommandContext(t.Context(), "/bin/sh", "-eu", "-c", tools+script)
				cmd.Dir, cmd.Env = dir, []string{}
				out, err := cmd.CombinedOutput()
				if string(out) != tc.output || (err != nil) != tc.wantBusy {
					t.Fatalf("unmount got %v and %q, want failure %v and %q", err, out, tc.wantBusy, tc.output)
				}
				return status(err != nil)
			})
			f.template, f.validatedTemplate.VolumeSlots = "/template", 2
			f.driver = &fcLiveVolumeTestDriver{detach: func(_ context.Context, id string, slot int) error {
				calls.WriteString("detach ")
				if id != i.ID || slot != 1 {
					t.Fatalf("detach got (%s, %d)", id, slot)
				}
				return nil
			}}
			err := f.DetachLiveVolume(t.Context(), i, FCVolumeDrive{Slot: 1, VolumeID: "disk", HostPath: "/images/disk", ReadOnly: tc.readOnly})
			wantCalls := "guest detach "
			var wantErr error
			if tc.wantBusy {
				wantCalls, wantErr = "guest ", volumes.ErrVolumeBusy
			}
			if !errors.Is(err, wantErr) || calls.String() != wantCalls {
				t.Fatalf("got %v and calls %q, want %v and %q", err, calls.String(), wantErr, wantCalls)
			}
		})
	}
}

func TestFCGuestVolumePrep(t *testing.T) {
	// Use a regular file for the device and intercept only the Python ioctl
	// boundary so the fallback still has to pack the native BLKROSET value.
	python3, err := exec.LookPath("python3")
	fcMust(t, err)
	setup := strings.Replace(fcVolumeMountSetup, `[ -b "$dev" ]`, `[ -f "$dev" ]`, 1)
	const blockdev = `blockdev() { echo "blockdev $*"; }`
	const commands = "blockdev --flushbufs disk\nblockdev --setro disk\nblockdev --flushbufs disk\nblockdev --setrw disk\n"
	const python = "flush\nBLKROSET 1\nflush\nBLKROSET 0\n"
	for _, tc := range []struct {
		name, tools, current, expected, output string
		fail                                   bool
	}{
		{"settled", blockdev, "32768", "32768", commands, false},
		{"wrong capacity", blockdev, "2", "32768", "wait\n" + commands, false},
		{"busybox", `busybox() { echo "busybox $*"; }`, "1", "0", "wait\n" + strings.ReplaceAll(commands, "blockdev", "busybox blockdev"), false},
		{"python3", "", "1", "0", "wait\n" + python, false},
		{"missing applet", `busybox() { return 1; }`, "2", "0", python, false},
		{"unsupported mode", `blockdev() { [ "$1" = --flushbufs ]; }`, "2", "0", python, false},
		{"cannot set mode", `blockdev() { [ "$1" = --flushbufs ]; }; python3() { return 1; }`, "2", "0", "", true},
		{"timeout", `sleep() { :; }`, "1", "0", "disk: timed out waiting for capacity to settle\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := setup + `
PATH=.
: > disk
echo "$1" > size
sleep() { echo wait; echo 32768 > size; }
python3() {
    [ "$1" = -c ] || return 1
    shift
    "$PYTHON" -c 'import fcntl, os, struct, sys
def ioctl(fd, request, arg):
    assert os.path.samestat(os.fstat(fd), os.stat("disk"))
    if request == 0x1261 and arg == 0:
        print("flush")
    else:
        assert request == 0x125d
        print("BLKROSET", struct.unpack("i", arg)[0])
fcntl.ioctl = ioctl
exec(sys.argv.pop(1))' "$@"
}
` + tc.tools + `
cg_prep_vol disk size "$2" --setro
cg_prep_vol disk size "$2" --setrw
`
			cmd := exec.CommandContext(t.Context(), "/bin/sh", "-eu", "-c", script, "sh", tc.current, tc.expected)
			cmd.Dir, cmd.Env = t.TempDir(), []string{"PYTHON=" + python3}
			out, err := cmd.CombinedOutput()
			if (err != nil) != tc.fail || string(out) != tc.output {
				t.Fatalf("guest volume prep: %v, output %q, want %q", err, out, tc.output)
			}
		})
	}
}
