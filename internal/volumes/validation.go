package volumes

import (
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/guestvolume"
)

const (
	DefaultMountPath     = "/workspace"
	MaxVolumesPerSandbox = 8
	MinVolumeSizeMiB     = 1
	MaxVolumeSizeMiB     = 1024 * 1024
	DefaultLeaseTTL      = 5 * time.Minute
	MaxLeaseTTL          = 24 * time.Hour
	MaxLabelCount        = 64
	MaxLabelKeyLen       = 63
	MaxLabelValueLen     = 256
	MaxMountPathLen      = guestvolume.MaxMountPathLen
	mib                  = 1 << 20
)

func invalid(field string) error { return fmt.Errorf("%w: %s", ErrInvalidInput, field) }

func ValidateMountPath(p string) error {
	if err := guestvolume.ValidateMountPath(p); err != nil {
		return invalid(err.Error())
	}
	return nil
}

// VolumeMountSpec describes one volume mounted into a sandbox.
type VolumeMountSpec struct {
	VolumeID  string
	MountPath string
	ReadOnly  bool
}

// ValidateVolumeMounts returns a normalized copy of the supplied mounts.
func ValidateVolumeMounts(mounts []VolumeMountSpec) ([]VolumeMountSpec, error) {
	if len(mounts) > MaxVolumesPerSandbox {
		return nil, invalid("too many volume mounts")
	}
	if len(mounts) == 0 {
		return nil, nil
	}

	normalized := make([]VolumeMountSpec, len(mounts))
	for i, mount := range mounts {
		if err := ValidateVolumeID(mount.VolumeID); err != nil {
			return nil, fmt.Errorf("volume mount %d: %w", i, err)
		}
		if mount.MountPath == "" {
			mount.MountPath = DefaultMountPath
		}
		if err := ValidateMountPath(mount.MountPath); err != nil {
			return nil, fmt.Errorf("volume mount %d: %w", i, err)
		}
		for j, prev := range normalized[:i] {
			if mount.VolumeID == prev.VolumeID {
				return nil, fmt.Errorf("volume mounts %d and %d: %w", j, i, invalid("duplicate volume ID"))
			}
			if mount.MountPath == prev.MountPath ||
				strings.HasPrefix(mount.MountPath, prev.MountPath+"/") ||
				strings.HasPrefix(prev.MountPath, mount.MountPath+"/") {
				return nil, fmt.Errorf("volume mounts %d and %d: %w", j, i, invalid("overlapping mount paths"))
			}
		}
		normalized[i] = mount
	}
	return normalized, nil
}

var (
	namePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`)
	idPattern   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$`)
)

func ValidateVolumeName(name string) error {
	if len(name) > 63 || !namePattern.MatchString(name) || strings.Contains(name, "..") {
		return invalid("volume name")
	}
	return nil
}

func validateID(s, field string) error {
	if len(s) > 128 || !idPattern.MatchString(s) || strings.Contains(s, "..") {
		return invalid(field)
	}
	return nil
}

func ValidateVolumeID(id string) error  { return validateID(id, "volume ID") }
func ValidateSandboxID(id string) error { return validateID(id, "sandbox ID") }
func ValidateNodeID(id string) error    { return validateID(id, "node ID") }

func ValidateSizeMiB(size int64) error {
	if size < MinVolumeSizeMiB || size > MaxVolumeSizeMiB {
		return invalid("size in MiB")
	}
	return nil
}

func ValidateFilesystem(fs FilesystemType) error {
	if fs != FilesystemExt4 {
		return invalid("filesystem")
	}
	return nil
}

func ValidateLabels(labels map[string]string) error {
	if len(labels) > MaxLabelCount {
		return invalid("label count")
	}
	for k, v := range labels {
		if len(k) > MaxLabelKeyLen || validateID(k, "label key") != nil {
			return invalid("label key")
		}
		if len(v) > MaxLabelValueLen || !utf8.ValidString(v) || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return invalid("label value")
		}
	}
	return nil
}

func ValidateVolumeSpec(s VolumeSpec) error {
	if s.ID != "" {
		if err := ValidateVolumeID(s.ID); err != nil {
			return err
		}
	}
	if err := ValidateVolumeName(s.Name); err != nil {
		return err
	}
	if err := ValidateSizeMiB(s.SizeMiB); err != nil {
		return err
	}
	if s.Filesystem != "" {
		if err := ValidateFilesystem(s.Filesystem); err != nil {
			return err
		}
	}
	if s.MountPath != "" {
		if err := ValidateMountPath(s.MountPath); err != nil {
			return err
		}
	}
	return ValidateLabels(s.Labels)
}

func validateTTL(ttl time.Duration) error {
	if ttl < 0 || ttl > MaxLeaseTTL {
		return invalid("lease TTL")
	}
	return nil
}

func validateBinding(volumeID, sandboxID string) error {
	if err := ValidateVolumeID(volumeID); err != nil {
		return err
	}
	return ValidateSandboxID(sandboxID)
}

func validateLease(volumeID, sandboxID, nodeID, mount string, ttl time.Duration) error {
	if err := validateBinding(volumeID, sandboxID); err != nil {
		return err
	}
	if err := ValidateNodeID(nodeID); err != nil {
		return err
	}
	if mount != "" {
		if err := ValidateMountPath(mount); err != nil {
			return err
		}
	}
	return validateTTL(ttl)
}

func ValidateAttachSpec(s AttachSpec) error {
	return validateLease(s.VolumeID, s.SandboxID, s.NodeID, s.MountPath, s.LeaseTTL)
}

func ValidateReattachSpec(s ReattachSpec) error {
	return validateLease(s.VolumeID, s.SandboxID, s.NodeID, s.MountPath, s.LeaseTTL)
}

func validState(state VolumeState) bool {
	switch state {
	case VolumeStateAvailable, VolumeStateAttached, VolumeStateDeleting, VolumeStateError:
		return true
	}
	return false
}
