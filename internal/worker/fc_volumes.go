package worker

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/volumes"
)

// FCVolumeDrive describes a non-root Firecracker disk and its guest mount.
type FCVolumeDrive struct {
	DriveID, VolumeID, HostPath, GuestDev, MountPath string
	ReadOnly                                         bool
	SizeBytes                                        int64
	FenceToken                                       uint64
}

// ValidateFCVolumeDrives returns a normalized copy in device order.
func ValidateFCVolumeDrives(drives []FCVolumeDrive) ([]FCVolumeDrive, error) {
	var specs [volumes.MaxVolumesPerSandbox]volumes.VolumeMountSpec
	if len(drives) > len(specs) {
		return nil, fmt.Errorf("%w: too many Firecracker volume drives", volumes.ErrInvalidInput)
	}
	for i, d := range drives {
		specs[i] = volumes.VolumeMountSpec{VolumeID: d.VolumeID, MountPath: d.MountPath, ReadOnly: d.ReadOnly}
	}
	mounts, err := volumes.ValidateVolumeMounts(specs[:len(drives)])
	if err != nil {
		return nil, err
	}
	normalized := slices.Clone(drives)
	for i, d := range normalized {
		if !filepath.IsAbs(d.HostPath) || filepath.Clean(d.HostPath) != d.HostPath || strings.ContainsRune(d.HostPath, 0) {
			return nil, fmt.Errorf("%w: volume drive %d host path must be clean and absolute", volumes.ErrInvalidInput, i)
		}
		id := firecracker.VolumeDriveID(i)
		dev := "/dev/vd" + string(rune('b'+i))
		if d.DriveID != "" && d.DriveID != id {
			return nil, fmt.Errorf("%w: volume drive %d must use drive ID %s", volumes.ErrInvalidInput, i, id)
		}
		if d.GuestDev != "" && d.GuestDev != dev {
			return nil, fmt.Errorf("%w: volume drive %d must use guest device %s", volumes.ErrInvalidInput, i, dev)
		}
		d.DriveID, d.GuestDev, d.MountPath = id, dev, mounts[i].MountPath
		normalized[i] = d
	}
	return normalized, nil
}

type fcVolumeDrivesKey struct{}

// WithVolumeDrives stores a copy of the drives in ctx.
func WithVolumeDrives(ctx context.Context, drives []FCVolumeDrive) context.Context {
	return context.WithValue(ctx, fcVolumeDrivesKey{}, slices.Clone(drives))
}

// VolumeDrivesFromContext returns a copy of the drives specified in ctx.
func VolumeDrivesFromContext(ctx context.Context) []FCVolumeDrive {
	drives, _ := ctx.Value(fcVolumeDrivesKey{}).([]FCVolumeDrive)
	return slices.Clone(drives)
}

// SupportsVolumeDrives reports whether the validated template can accept the
// requested images. PATCH can replace a backing file, not change its write mode.
func (f *Firecracker) SupportsVolumeDrives(templateID string, count int, readOnly bool) bool {
	if count < 0 || readOnly {
		return false
	}
	if entry, ok := f.registeredTemplate(templateID); ok {
		return count <= entry.manifest.VolumeSlots
	}
	return len(f.w.config.Templates) == 0 && f.template != "" && count <= f.validatedTemplate.VolumeSlots
}

func quoteFCVolumePath(path string) string {
	return "'" + strings.ReplaceAll(path, "'", "'\"'\"'") + "'"
}

const fcVolumeToolPath = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"

// ValidateMountPath excludes whitespace and backslashes, so mountinfo's
// fifth field can be compared literally without decoding octal escapes.
const fcVolumeSetup = fcVolumeToolPath + `cg_mounted() {
    while read -r _ _ _ _ point _; do
        [ "$point" = "$1" ] && return 0
    done < /proc/self/mountinfo
    return 1
}
`

// A matching mount can be hidden by another mount at the same path.
const fcVolumeResumeSetup = `cg_resumed_mounted() {
    mounted=false
    while read -r _ _ _ _ point rest; do
        [ "$point" = "$1" ] || continue
        after=${rest#* - }
        src=${after#* }
        src=${src%% *}
        if [ "$src" != "$2" ]; then
            echo "$point: mounted from $src, expected $2" >&2
            exit 1
        fi
        mounted=true
    done < /proc/self/mountinfo || exit 1
    [ "$mounted" = true ]
}
`

// Restore updates virtio capacity asynchronously. Once it settles, evict any
// cached zeros from the template's one-sector placeholder before mounting.
const fcVolumeMountSetup = fcVolumeToolPath + `cg_prep_vol() {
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
        python3 -c 'import fcntl,os,sys; fd=os.open(sys.argv[1],os.O_RDONLY); fcntl.ioctl(fd,0x1261,0); os.close(fd)' "$dev"
    fi
}
`

// MountGuestVolumeDrives creates the guest mount points and mounts the disks.
func (f *Firecracker) MountGuestVolumeDrives(ctx context.Context, i core.Instance, drives []FCVolumeDrive, resumeExisting bool) error {
	drives, err := ValidateFCVolumeDrives(drives)
	if err != nil || len(drives) == 0 {
		return err
	}
	var script strings.Builder
	script.WriteString(fcVolumeMountSetup)
	if resumeExisting {
		script.WriteString(fcVolumeResumeSetup)
	}
	for _, d := range drives {
		dev, mount := quoteFCVolumePath(d.GuestDev), quoteFCVolumePath(d.MountPath)
		if resumeExisting {
			fmt.Fprintf(&script, "if ! cg_resumed_mounted %s %s; then\n", mount, dev)
		}
		fmt.Fprintf(&script, "    cg_prep_vol %s '/sys/block/%s/size' %d\n", dev, filepath.Base(d.GuestDev), max(d.SizeBytes/512, 0))
		fmt.Fprintf(&script, "    mkdir -p -- %s\n    mount", mount)
		if d.ReadOnly {
			script.WriteString(" -o ro")
		}
		fmt.Fprintf(&script, " -- %s %s\n", dev, mount)
		if resumeExisting {
			script.WriteString("fi\n")
		}
	}
	return f.shell(ctx, i, i.AccessToken, script.String())
}

// SyncGuestVolumeDrives flushes the disks without disturbing snapshot mounts.
func (f *Firecracker) SyncGuestVolumeDrives(ctx context.Context, i core.Instance, drives []FCVolumeDrive) error {
	return f.quiesceGuestVolumeDrives(ctx, i, drives, false)
}

// UnmountGuestVolumeDrives flushes and unmounts the disks in reverse order.
func (f *Firecracker) UnmountGuestVolumeDrives(ctx context.Context, i core.Instance, drives []FCVolumeDrive) error {
	return f.quiesceGuestVolumeDrives(ctx, i, drives, true)
}

func (f *Firecracker) quiesceGuestVolumeDrives(ctx context.Context, i core.Instance, drives []FCVolumeDrive, unmount bool) error {
	if !f.mountGuestVolumes || len(drives) == 0 {
		return nil
	}
	drives, err := ValidateFCVolumeDrives(drives)
	if err != nil {
		return err
	}
	var script strings.Builder
	script.WriteString(fcVolumeSetup + "status=0\nsync || status=1\n")
	for _, d := range slices.Backward(drives) {
		if d.ReadOnly && !unmount {
			continue
		}
		mount := quoteFCVolumePath(d.MountPath)
		fmt.Fprintf(&script, "if cg_mounted %s; then\n", mount)
		if !d.ReadOnly {
			fmt.Fprintf(&script, "    fstrim -- %s 2>/dev/null || true\n", mount)
		}
		if unmount {
			fmt.Fprintf(&script, "    umount -- %s || status=1\n", mount)
		}
		script.WriteString("fi\n")
	}
	script.WriteString("exit \"$status\"\n")
	return f.shell(ctx, i, i.AccessToken, script.String())
}
