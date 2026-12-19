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

// MountGuestVolumeDrives creates the guest mount points and mounts the disks.
func (f *Firecracker) MountGuestVolumeDrives(ctx context.Context, i core.Instance, drives []FCVolumeDrive) error {
	drives, err := ValidateFCVolumeDrives(drives)
	if err != nil || len(drives) == 0 {
		return err
	}
	var script strings.Builder
	for _, d := range drives {
		mount := quoteFCVolumePath(d.MountPath)
		fmt.Fprintf(&script, "mkdir -p -- %s\nmount", mount)
		if d.ReadOnly {
			script.WriteString(" -o ro")
		}
		fmt.Fprintf(&script, " -- %s %s\n", quoteFCVolumePath(d.GuestDev), mount)
	}
	return f.shell(ctx, i, i.AccessToken, script.String())
}

// UnmountGuestVolumeDrives unmounts the disks in reverse order.
func (f *Firecracker) UnmountGuestVolumeDrives(ctx context.Context, i core.Instance, drives []FCVolumeDrive) error {
	drives, err := ValidateFCVolumeDrives(drives)
	if err != nil || len(drives) == 0 {
		return err
	}
	var script strings.Builder
	for _, d := range slices.Backward(drives) {
		fmt.Fprintf(&script, "umount -- %s\n", quoteFCVolumePath(d.MountPath))
	}
	return f.shell(ctx, i, i.AccessToken, script.String())
}
