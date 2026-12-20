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
	"reflect"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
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
		{"read-only", drive.HostPath, 1, true},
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
	ctx := WithVolumeDrives(t.Context(), []FCVolumeDrive{drive})
	mounts := 0
	next := f.w.client.Transport
	f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/process.Process/Start" {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			if strings.Contains(string(body), "mount -- '/dev/vdb' '/workspace'") {
				mounts++
			}
		}
		return next.RoundTrip(r)
	})
	f.SetGuestVolumeMounts(true)
	_, err := f.Provision(ctx, i, core.Storage{})
	fcMust(t, err)
	if driver.input.VolumeSlots != 2 || !reflect.DeepEqual(driver.input.VolumePaths, []string{drive.HostPath}) || mounts != 1 {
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

func TestFCSupportsVolumeDrives(t *testing.T) {
	f, _, _ := fcCycleFixture(t)
	f.template = f.w.config.TemplateDir
	if f.SupportsVolumeDrives("legacy", 1, false) {
		t.Fatal("legacy snapshot advertises volume slots")
	}
	f.validatedTemplate.VolumeSlots = 1
	if !f.SupportsVolumeDrives("legacy", 1, false) || f.SupportsVolumeDrives("legacy", 2, false) || f.SupportsVolumeDrives("legacy", 1, true) {
		t.Fatal("single-template drive limits not enforced")
	}
	f.w.config.Templates = []TemplateConfig{{ID: "static"}}
	static, dynamic := fcValidatedTemplate{manifest: f.validatedTemplate}, fcValidatedTemplate{manifest: f.validatedTemplate}
	dynamic.manifest.VolumeSlots = 2
	f.templates = map[string]fcValidatedTemplate{"static": static}
	f.dynamicTemplates = map[string]fcValidatedTemplate{"dynamic": dynamic}
	if f.SupportsVolumeDrives("unknown", 1, false) || f.SupportsVolumeDrives("static", 2, false) ||
		!f.SupportsVolumeDrives("dynamic", 2, false) || f.SupportsVolumeDrives("dynamic", -1, false) ||
		f.SupportsVolumeDrives("dynamic", 2, true) {
		t.Fatal("registered template drive limits not enforced")
	}
}

const wantVolumeFlushPython = `import fcntl,os,sys; fd=os.open(sys.argv[1],os.O_RDONLY); fcntl.ioctl(fd,0x1261,0); os.close(fd)`

func TestFCGuestVolumeDriveCommands(t *testing.T) {
	i := core.Instance{AccessToken: "volume-access-token", Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: 24983}}}
	drives := []FCVolumeDrive{
		{VolumeID: "one", HostPath: "/images/one", SizeBytes: 16 << 20},
		{VolumeID: "two", HostPath: "/images/two", MountPath: "/data/a'$(touch${IFS}bad);*", ReadOnly: true},
	}
	const quotedPath = `'/data/a'"'"'$(touch${IFS}bad);*'`
	wantScripts := []string{
		`PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
cg_prep_vol() {
    dev=$1 sys=$2 want=$3 retries=250
    while :; do
        if [ -b "$dev" ] && [ -r "$sys" ] && read -r cur < "$sys"; then
            case "$want" in
                0) [ "$cur" -gt 1 ] && break ;;
                *) [ "$cur" = "$want" ] && break ;;
            esac
        fi
        if [ "$retries" -eq 0 ]; then
            echo "$dev: timed out waiting for capacity to settle" >&2
            return 1
        fi
        retries=$((retries - 1))
        sleep 0.02 2>/dev/null || sleep 1
    done
    if command -v blockdev >/dev/null 2>&1; then
        blockdev --flushbufs "$dev"
    elif command -v busybox >/dev/null 2>&1 && busybox blockdev --flushbufs "$dev" 2>/dev/null; then
        return 0
    else
        python3 -c '` + wantVolumeFlushPython + `' "$dev"
    fi
}
cg_prep_vol '/dev/vdb' '/sys/block/vdb/size' 32768
mkdir -p -- '/workspace'
mount -- '/dev/vdb' '/workspace'
cg_prep_vol '/dev/vdc' '/sys/block/vdc/size' 0
mkdir -p -- ` + quotedPath + `
mount -o ro -- '/dev/vdc' ` + quotedPath + "\n",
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

func TestFCGuestVolumePrep(t *testing.T) {
	// Use a regular file as the device and shell functions as the only guest tools.
	setup := strings.Replace(fcVolumeMountSetup, `[ -b "$dev" ]`, `[ -f "$dev" ]`, 1)
	const blockdev = `blockdev() { echo "blockdev $*"; }`
	const python = "python3\n-c\n" + wantVolumeFlushPython + "\ndisk\n"
	for _, tc := range []struct {
		name, tools, current, expected, output string
		fail                                   bool
	}{
		{"settled", blockdev, "32768", "32768", "blockdev --flushbufs disk\n", false},
		{"wrong capacity", blockdev, "2", "32768", "wait\nblockdev --flushbufs disk\n", false},
		{"busybox", `busybox() { echo "busybox $*"; }`, "1", "0", "wait\nbusybox blockdev --flushbufs disk\n", false},
		{"python3", "", "1", "0", "wait\n" + python, false},
		{"missing applet", `busybox() { return 1; }`, "2", "0", python, false},
		{"timeout", `sleep() { :; }`, "1", "0", "disk: timed out waiting for capacity to settle\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := setup + `
PATH=.
: > disk
echo "$1" > size
sleep() { echo wait; echo 32768 > size; }
python3() { printf '%s\n' python3 "$@"; }
` + tc.tools + `
cg_prep_vol disk size "$2"
`
			cmd := exec.CommandContext(t.Context(), "/bin/sh", "-eu", "-c", script, "sh", tc.current, tc.expected)
			cmd.Dir, cmd.Env = t.TempDir(), []string{}
			out, err := cmd.CombinedOutput()
			if (err != nil) != tc.fail || string(out) != tc.output {
				t.Fatalf("guest volume prep: %v, output %q, want %q", err, out, tc.output)
			}
		})
	}
}
