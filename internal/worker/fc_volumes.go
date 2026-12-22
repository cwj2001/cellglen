package worker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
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
	// Slot is zero-based. In a boot request, zero defaults to the slice index.
	Slot       int
	ReadOnly   bool
	SizeBytes  int64
	FenceToken uint64
}

// ErrLiveVolumeRollback indicates the host drive could not be detached after a
// failed guest mount. The caller must retain the attachment lease.
var ErrLiveVolumeRollback = errors.New("Firecracker live volume rollback failed")

type fcLiveVolumeDriver interface {
	AttachVolume(ctx context.Context, id string, slot int, hostPath string, readOnly bool) error
	DetachVolume(ctx context.Context, id string, slot int) error
}

// ValidateFCVolumeDrives returns a normalized copy in device order.
func ValidateFCVolumeDrives(drives []FCVolumeDrive) ([]FCVolumeDrive, error) {
	var specs [volumes.MaxVolumesPerSandbox]volumes.VolumeMountSpec
	if len(drives) == 0 {
		return drives[:0:0], nil
	}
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
	var used [volumes.MaxVolumesPerSandbox]bool
	normalized := make([]FCVolumeDrive, len(drives))
	for i, d := range drives {
		if d.Slot == 0 {
			d.Slot = i
		}
		d.MountPath = mounts[i].MountPath
		d, err := normalizeFCVolumeDrive(d)
		if err != nil {
			return nil, err
		}
		if used[d.Slot] {
			return nil, fmt.Errorf("%w: duplicate Firecracker volume slot %d", volumes.ErrInvalidInput, d.Slot)
		}
		used[d.Slot] = true
		normalized[i] = d
	}
	slices.SortFunc(normalized, func(a, b FCVolumeDrive) int { return cmp.Compare(a.Slot, b.Slot) })
	return normalized, nil
}

// fcVolumePaths materializes the slot map expected by the startup driver.
// Drives have already been validated and sorted by slot.
func fcVolumePaths(drives []FCVolumeDrive, maxSlots int) ([]string, error) {
	if len(drives) == 0 {
		return nil, nil
	}
	last := drives[len(drives)-1].Slot
	if last >= maxSlots {
		return nil, errors.New("Firecracker template does not have enough volume slots")
	}
	paths := make([]string, last+1)
	next := 0
	for _, drive := range drives {
		for next < drive.Slot {
			paths[next] = firecracker.JailVolumePlaceholder(next)
			next++
		}
		paths[drive.Slot] = drive.HostPath
		next++
	}
	return paths, nil
}

func normalizeFCVolumeDrive(d FCVolumeDrive) (FCVolumeDrive, error) {
	slot := d.Slot
	if slot < 0 || slot >= volumes.MaxVolumesPerSandbox {
		return FCVolumeDrive{}, fmt.Errorf("%w: Firecracker volume slot %d out of bounds", volumes.ErrInvalidInput, slot)
	}
	if !filepath.IsAbs(d.HostPath) || filepath.Clean(d.HostPath) != d.HostPath || d.HostPath == "/" ||
		d.HostPath == firecracker.JailVolumePlaceholder(slot) || strings.ContainsRune(d.HostPath, 0) {
		return FCVolumeDrive{}, fmt.Errorf("%w: volume slot %d host path must be clean and absolute", volumes.ErrInvalidInput, slot)
	}
	id := firecracker.VolumeDriveID(slot)
	dev := "/dev/vd" + string(rune('b'+slot))
	if d.DriveID != "" && d.DriveID != id {
		return FCVolumeDrive{}, fmt.Errorf("%w: volume slot %d must use drive ID %s", volumes.ErrInvalidInput, slot, id)
	}
	if d.GuestDev != "" && d.GuestDev != dev {
		return FCVolumeDrive{}, fmt.Errorf("%w: volume slot %d must use guest device %s", volumes.ErrInvalidInput, slot, dev)
	}
	d.DriveID, d.GuestDev = id, dev
	return d, nil
}

func validateSingleFCVolumeDrive(d FCVolumeDrive) (FCVolumeDrive, error) {
	if err := volumes.ValidateVolumeID(d.VolumeID); err != nil {
		return FCVolumeDrive{}, err
	}
	if d.MountPath == "" {
		d.MountPath = volumes.DefaultMountPath
	}
	if err := volumes.ValidateMountPath(d.MountPath); err != nil {
		return FCVolumeDrive{}, err
	}
	return normalizeFCVolumeDrive(d)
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
// requested images. The guest sets the access mode on each slot before mount.
func (f *Firecracker) SupportsVolumeDrives(templateID string, count int, _ bool) bool {
	slots, ok := f.volumeSlots(templateID)
	return ok && count >= 0 && count <= slots
}

func (f *Firecracker) volumeSlots(templateID string) (int, bool) {
	if entry, ok := f.registeredTemplate(templateID); ok {
		return entry.manifest.VolumeSlots, true
	}
	if len(f.w.config.Templates) == 0 && f.template != "" {
		return f.validatedTemplate.VolumeSlots, true
	}
	return 0, false
}

// SupportsLiveVolumeAttach reports how many drive slots the template can use
// with the current live volume driver.
func (f *Firecracker) SupportsLiveVolumeAttach(templateID string) (maxSlots int, ok bool) {
	driver, slots := f.liveVolumeSlots(templateID)
	return slots, driver != nil
}

func (f *Firecracker) liveVolumeSlots(templateID string) (fcLiveVolumeDriver, int) {
	if driver, ok := f.driver.(fcLiveVolumeDriver); ok {
		slots, found := f.volumeSlots(templateID)
		if found && slots > 0 {
			return driver, slots
		}
	}
	return nil, 0
}

func (f *Firecracker) liveVolume(ctx context.Context, i core.Instance, drive FCVolumeDrive) (fcLiveVolumeDriver, FCVolumeDrive, error) {
	drive, err := validateSingleFCVolumeDrive(drive)
	if err != nil {
		return nil, FCVolumeDrive{}, err
	}
	if err := volumes.ValidateSandboxID(i.ID); err != nil {
		return nil, FCVolumeDrive{}, err
	}
	if err := ctx.Err(); err != nil {
		return nil, FCVolumeDrive{}, err
	}
	driver, slots := f.liveVolumeSlots(i.TemplateID)
	if driver == nil {
		return nil, FCVolumeDrive{}, errors.New("Firecracker template or driver does not support live volumes")
	}
	if drive.Slot >= slots {
		return nil, FCVolumeDrive{}, fmt.Errorf("%w: Firecracker template has no volume slot %d", volumes.ErrInvalidInput, drive.Slot)
	}
	return driver, drive, nil
}

// AttachLiveVolume updates the backing drive before mounting it in the guest.
func (f *Firecracker) AttachLiveVolume(ctx context.Context, i core.Instance, drive FCVolumeDrive) error {
	driver, drive, err := f.liveVolume(ctx, i, drive)
	if err != nil {
		return err
	}
	n, err := f.readNetwork(i.ID)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if SharedDirOverlaps(n.SharedDirs, drive.MountPath) {
		return fmt.Errorf("%w: volume path overlaps a shared directory", volumes.ErrInvalidInput)
	}
	if err := driver.AttachVolume(ctx, i.ID, drive.Slot, drive.HostPath, drive.ReadOnly); err != nil {
		if errors.Is(err, firecracker.ErrVolumeChangeUnknown) {
			return errors.Join(ErrLiveVolumeRollback, err)
		}
		return fmt.Errorf("attach Firecracker volume drive: %w", err)
	}
	err = ctx.Err()
	attempted := err == nil
	if attempted {
		err = f.mountGuestVolumeDrive(ctx, i, drive)
		if err == nil {
			return nil
		}
	}
	mountErr := fmt.Errorf("mount Firecracker volume in guest: %w", err)
	rollbackCtx, cancel := f.w.operation(context.WithoutCancel(ctx))
	defer cancel()
	// Only a completed non-zero exit proves the mount script failed. A lost
	// response can leave a mounted disk, even after the request was canceled.
	var exit fcProcessExit
	if attempted && !errors.As(err, &exit) {
		if err := f.unmountGuestVolumeDrive(rollbackCtx, i, drive); err != nil {
			return fmt.Errorf("%w: %w; verify guest unmount: %w", ErrLiveVolumeRollback, mountErr, err)
		}
	}
	if err := driver.DetachVolume(rollbackCtx, i.ID, drive.Slot); err != nil {
		return fmt.Errorf("%w: %w; restore placeholder: %w", ErrLiveVolumeRollback, mountErr, err)
	}
	return mountErr
}

// DetachLiveVolume unmounts the guest filesystem before restoring the host placeholder.
func (f *Firecracker) DetachLiveVolume(ctx context.Context, i core.Instance, drive FCVolumeDrive) error {
	driver, drive, err := f.liveVolume(ctx, i, drive)
	if err != nil {
		return err
	}
	if err := f.unmountGuestVolumeDrive(ctx, i, drive); err != nil {
		return fmt.Errorf("%w: unmount Firecracker volume in guest: %w", volumes.ErrVolumeBusy, err)
	}
	if err := driver.DetachVolume(ctx, i.ID, drive.Slot); err != nil {
		return fmt.Errorf("detach Firecracker volume drive: %w", err)
	}
	return nil
}

func quoteFCVolumePath(path string) string {
	return "'" + strings.ReplaceAll(path, "'", "'\"'\"'") + "'"
}

const fcVolumeToolPath = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"

// ValidateMountPath excludes whitespace and backslashes, so mountinfo's
// fifth field can be compared literally without decoding octal escapes.
const fcVolumeMountedSetup = `cg_mounted() {
    while read -r _ _ _ _ point _; do
        if [ "$point" = "$1" ]; then return 0; fi
    done < /proc/self/mountinfo || exit 1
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
// BLKROSET persists across backing-file changes, so set it in both directions.
const fcVolumeMountSetup = fcVolumeToolPath + `cg_prep_vol() {
    dev=$1 sys=$2 want=$3 mode=$4 retries=250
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
    if command -v blockdev >/dev/null 2>&1 && blockdev --flushbufs "$dev" && blockdev "$mode" "$dev"; then
        return 0
    fi
    if command -v busybox >/dev/null 2>&1 && busybox blockdev --flushbufs "$dev" 2>/dev/null && busybox blockdev "$mode" "$dev" 2>/dev/null; then
        return 0
    fi
    python3 -c 'import fcntl, os, struct, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
fcntl.ioctl(fd, 0x1261, 0)
fcntl.ioctl(fd, 0x125d, struct.pack("i", int(sys.argv[2] == "--setro")))
os.close(fd)' "$dev" "$mode"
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
		appendFCVolumeMount(&script, d, dev, mount)
		if resumeExisting {
			script.WriteString("fi\n")
		}
	}
	return f.shell(ctx, i, i.AccessToken, script.String())
}

// MountGuestVolumeDrive mounts one already installed backing drive, without
// replacing an existing guest mount.
func (f *Firecracker) MountGuestVolumeDrive(ctx context.Context, i core.Instance, drive FCVolumeDrive) error {
	drive, err := validateSingleFCVolumeDrive(drive)
	if err != nil {
		return err
	}
	return f.mountGuestVolumeDrive(ctx, i, drive)
}

func (f *Firecracker) mountGuestVolumeDrive(ctx context.Context, i core.Instance, drive FCVolumeDrive) error {
	dev, mount := quoteFCVolumePath(drive.GuestDev), quoteFCVolumePath(drive.MountPath)
	var script strings.Builder
	script.WriteString(fcVolumeMountSetup + fcVolumeMountedSetup)
	fmt.Fprintf(&script, "if cg_mounted %s; then exit 1; fi\n", mount)
	appendFCVolumeMount(&script, drive, dev, mount)
	return f.shell(ctx, i, i.AccessToken, script.String())
}

func appendFCVolumeMount(script *strings.Builder, drive FCVolumeDrive, dev, mount string) {
	mode := "--setrw"
	if drive.ReadOnly {
		mode = "--setro"
	}
	fmt.Fprintf(script, "    cg_prep_vol %s '/sys/block/%s/size' %d %s\n", dev, filepath.Base(drive.GuestDev), max(drive.SizeBytes/512, 0), mode)
	fmt.Fprintf(script, "    mkdir -p -- %s\n    mount", mount)
	if drive.ReadOnly {
		script.WriteString(" -o ro")
	}
	fmt.Fprintf(script, " -- %s %s\n", dev, mount)
}

// Match the kernel device number, not the filesystem's reported source name.
// Refuse stacked mounts and aliases: unmounting just one must not leave the
// volume mounted when the driver switches back to the placeholder.
const fcLiveVolumeUnmountSetup = fcVolumeToolPath + `cg_volume_mounted() {
    read -r expected < "$2" || exit 1
    [ -n "$expected" ] || exit 1
    mounted=false
    while read -r _ _ device _ point _; do
        if [ "$point" = "$1" ]; then
            [ "$device" = "$expected" ] && [ "$mounted" = false ] || exit 1
            mounted=true
        elif [ "$device" = "$expected" ]; then
            exit 1
        fi
    done < /proc/self/mountinfo || exit 1
    [ "$mounted" = true ]
}
sync
`

// UnmountGuestVolumeDrive flushes and unmounts the specified guest device.
// An absent mount is safe to retry; a conflicting or busy mount is not.
func (f *Firecracker) UnmountGuestVolumeDrive(ctx context.Context, i core.Instance, drive FCVolumeDrive) error {
	drive, err := validateSingleFCVolumeDrive(drive)
	if err != nil {
		return err
	}
	return f.unmountGuestVolumeDrive(ctx, i, drive)
}

func (f *Firecracker) unmountGuestVolumeDrive(ctx context.Context, i core.Instance, drive FCVolumeDrive) error {
	mount := quoteFCVolumePath(drive.MountPath)
	var script strings.Builder
	script.WriteString(fcLiveVolumeUnmountSetup)
	fmt.Fprintf(&script, "if cg_volume_mounted %s '/sys/block/%s/dev'; then\n", mount, filepath.Base(drive.GuestDev))
	if !drive.ReadOnly {
		appendFCVolumeTrim(&script, mount)
	}
	fmt.Fprintf(&script, "    umount -- %s\nfi\n", mount)
	return f.shell(ctx, i, i.AccessToken, script.String())
}

func appendFCVolumeTrim(script *strings.Builder, mount string) {
	fmt.Fprintf(script, "    fstrim -- %s 2>/dev/null || true\n", mount)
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
	script.WriteString(fcVolumeToolPath + fcVolumeMountedSetup + "status=0\nsync || status=1\n")
	for _, d := range slices.Backward(drives) {
		if d.ReadOnly && !unmount {
			continue
		}
		mount := quoteFCVolumePath(d.MountPath)
		fmt.Fprintf(&script, "if cg_mounted %s; then\n", mount)
		if !d.ReadOnly {
			appendFCVolumeTrim(&script, mount)
		}
		if unmount {
			fmt.Fprintf(&script, "    umount -- %s || status=1\n", mount)
		}
		script.WriteString("fi\n")
	}
	script.WriteString("exit \"$status\"\n")
	return f.shell(ctx, i, i.AccessToken, script.String())
}
