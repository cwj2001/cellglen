package worker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestvolume"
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

// VolumeMountMode selects how to handle guest mounts at startup.
type VolumeMountMode uint8

const (
	MountFresh VolumeMountMode = iota
	MountResumeExisting
	MountRequireExisting
)

type volumeMountModeKey struct{}

// WithVolumeMountMode selects the guest mount protocol. In particular,
// MountRequireExisting verifies mounts restored in memory without mounting.
func WithVolumeMountMode(ctx context.Context, mode VolumeMountMode) context.Context {
	return context.WithValue(ctx, volumeMountModeKey{}, mode)
}

// VolumeMountModeFromContext returns the explicitly requested mode, or MountFresh.
func VolumeMountModeFromContext(ctx context.Context) VolumeMountMode {
	mode, _ := ctx.Value(volumeMountModeKey{}).(VolumeMountMode)
	return mode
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

// LiveVolumeStageID is the Firecracker helper's directory component for a
// logical sandbox. A physical ID bound to another owner is not a sandbox ID.
func (f *Firecracker) LiveVolumeStageID(sid string) string {
	binding := f.resolveRunBinding(sid)
	if binding.resourceSID != sid {
		return ""
	}
	return binding.nativeID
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
	nativeID := f.resolveRunBinding(i.ID).nativeID
	if err := driver.AttachVolume(ctx, nativeID, drive.Slot, drive.HostPath, drive.ReadOnly); err != nil {
		if errors.Is(err, firecracker.ErrVolumeChangeUnknown) {
			return errors.Join(ErrLiveVolumeRollback, err)
		}
		return fmt.Errorf("attach Firecracker volume drive: %w", err)
	}
	err = ctx.Err()
	if err == nil {
		err = f.requestGuestVolume(ctx, i, guestvolume.MountPath, drive, MountFresh)
		if err == nil {
			return nil
		}
	}
	mountErr := fmt.Errorf("mount Firecracker volume in guest: %w", err)
	rollbackCtx, cancel := f.w.operation(context.WithoutCancel(ctx))
	defer cancel()
	// Only 422 certifies that a failed mount left the device unused and
	// flushed. Otherwise it might still be mounted even if the caller canceled.
	if !errors.Is(err, fcGuestVolumeStatus(http.StatusUnprocessableEntity)) {
		if err := f.requestGuestVolume(rollbackCtx, i, guestvolume.UnmountPath, drive, MountFresh); err != nil {
			return fmt.Errorf("%w: %w; verify guest unmount: %w", ErrLiveVolumeRollback, mountErr, err)
		}
	}
	if err := driver.DetachVolume(rollbackCtx, nativeID, drive.Slot); err != nil {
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
	nativeID := f.resolveRunBinding(i.ID).nativeID
	if err := f.requestGuestVolume(ctx, i, guestvolume.UnmountPath, drive, MountFresh); err != nil {
		return fmt.Errorf("%w: unmount Firecracker volume in guest: %w", volumes.ErrVolumeBusy, err)
	}
	if err := driver.DetachVolume(ctx, nativeID, drive.Slot); err != nil {
		return fmt.Errorf("detach Firecracker volume drive: %w", err)
	}
	return nil
}

type fcGuestVolumeStatus int

func (s fcGuestVolumeStatus) Error() string {
	return fmt.Sprintf("internal envd volume operation refused (HTTP %d)", s)
}

// ErrGuestVolumeUnmountBusy identifies envd's unmount conflict, not other
// failures that may prevent a volume from being detached.
var ErrGuestVolumeUnmountBusy = errors.New("internal envd volume operation refused (HTTP 409)")

// OnlyGuestVolumeUnmountBusy reports whether every failed unmount returned
// a guest conflict. A single transport or filesystem error invalidates the cut.
func OnlyGuestVolumeUnmountBusy(err error) bool {
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		errs := e.Unwrap()
		for _, cause := range errs {
			if !OnlyGuestVolumeUnmountBusy(cause) {
				return false
			}
		}
		return len(errs) != 0
	case interface{ Unwrap() error }:
		return OnlyGuestVolumeUnmountBusy(e.Unwrap())
	default:
		return err == ErrGuestVolumeUnmountBusy
	}
}

func (f *Firecracker) requestGuestVolume(ctx context.Context, i core.Instance, path string, drive FCVolumeDrive, mode VolumeMountMode) error {
	req := guestvolume.Request{
		Device: drive.GuestDev, MountPath: drive.MountPath, SizeBytes: drive.SizeBytes,
		ReadOnly: drive.ReadOnly, ResumeExisting: mode == MountResumeExisting, RequireExisting: mode == MountRequireExisting,
	}
	// As with other authenticated bootstrap calls, don't follow redirects
	// carrying the guest token, or accept a different endpoint's response.
	client := *f.w.client
	client.CheckRedirect = stopEnvdRedirect
	res, err := f.w.responseWithClient(ctx, &client, i, http.MethodPost, path, i.AccessToken, req)
	switch {
	case err != nil:
		return fmt.Errorf("%s %s: %w", path, drive.GuestDev, err)
	case res.status == http.StatusNoContent:
		return nil
	case path == guestvolume.UnmountPath && res.status == http.StatusConflict:
		return fmt.Errorf("%s %s: %w", path, drive.GuestDev, ErrGuestVolumeUnmountBusy)
	case res.status == http.StatusNotFound:
		return fmt.Errorf("%s %s: guest envd lacks native volume support (HTTP 404); update the guest image", path, drive.GuestDev)
	default:
		return fmt.Errorf("%s %s: %w", path, drive.GuestDev, fcGuestVolumeStatus(res.status))
	}
}

// MountGuestVolumeDrives mounts or verifies the disks using the selected mode.
func (f *Firecracker) MountGuestVolumeDrives(ctx context.Context, i core.Instance, drives []FCVolumeDrive, mode VolumeMountMode) error {
	drives, err := ValidateFCVolumeDrives(drives)
	if err != nil {
		return err
	}
	for _, drive := range drives {
		if err := f.requestGuestVolume(ctx, i, guestvolume.MountPath, drive, mode); err != nil {
			return err
		}
	}
	return nil
}

// MountGuestVolumeDrive mounts one already installed backing drive, without
// replacing an existing guest mount.
func (f *Firecracker) MountGuestVolumeDrive(ctx context.Context, i core.Instance, drive FCVolumeDrive) error {
	drive, err := validateSingleFCVolumeDrive(drive)
	if err != nil {
		return err
	}
	return f.requestGuestVolume(ctx, i, guestvolume.MountPath, drive, MountFresh)
}

// UnmountGuestVolumeDrive flushes and unmounts the specified guest device.
// An absent mount is safe to retry; a conflicting or busy mount is not.
func (f *Firecracker) UnmountGuestVolumeDrive(ctx context.Context, i core.Instance, drive FCVolumeDrive) error {
	drive, err := validateSingleFCVolumeDrive(drive)
	if err != nil {
		return err
	}
	return f.requestGuestVolume(ctx, i, guestvolume.UnmountPath, drive, MountFresh)
}

// UnmountGuestVolumeDrives flushes and unmounts the disks in reverse order.
func (f *Firecracker) UnmountGuestVolumeDrives(ctx context.Context, i core.Instance, drives []FCVolumeDrive) error {
	return f.quiesceGuestVolumeDrives(ctx, i, drives, guestvolume.UnmountPath)
}

// FreezeGuestVolumeWorkload stops guest writers for a final volume sync before
// removal. It leaves envd running and does not thaw or pause the VM.
func (f *Firecracker) FreezeGuestVolumeWorkload(ctx context.Context, i core.Instance) error {
	return f.w.freeze(ctx, i)
}

// SyncGuestVolumeDrives flushes the disks without disturbing snapshot mounts.
func (f *Firecracker) SyncGuestVolumeDrives(ctx context.Context, i core.Instance, drives []FCVolumeDrive) error {
	return f.quiesceGuestVolumeDrives(ctx, i, drives, guestvolume.SyncPath)
}

func (f *Firecracker) quiesceGuestVolumeDrives(ctx context.Context, i core.Instance, drives []FCVolumeDrive, path string) error {
	if !f.mountGuestVolumes || len(drives) == 0 {
		return nil
	}
	drives, err := ValidateFCVolumeDrives(drives)
	if err != nil {
		return err
	}
	var result error
	for _, drive := range slices.Backward(drives) {
		if err := f.requestGuestVolume(ctx, i, path, drive, MountFresh); err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}
