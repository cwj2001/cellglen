package worker

import (
	"errors"
	"fmt"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
)

// BootMode identifies how to start a VM on the template's shared rootfs.
type BootMode string

const (
	BootModeSnapshotRestore BootMode = "snapshot-restore"
	BootModeCold            BootMode = "cold"
)

// ErrUnsupportedSpec means the template cannot boot the requested geometry.
var ErrUnsupportedSpec = errors.New("unsupported runtime spec")

// Evaluate the selected template generation, even if its registration has since changed.
func (f *Firecracker) instanceBootMode(i core.Instance, tpl fcValidatedTemplate, registered bool) (BootMode, error) {
	m := tpl.manifest
	if !registered {
		if len(f.w.config.Templates) != 0 {
			return "", errors.New("unknown Firecracker template")
		}
		m = f.validatedTemplate
		if m.VCPUs == 0 {
			return BootModeSnapshotRestore, f.w.validateInstance(i)
		}
	}
	if !identifier.MatchString(i.ID) || core.ValidateStorageMode(i.StorageMode, i.StorageBindingID) != nil || (i.StorageMode != "none" && !identifier.MatchString(i.StorageBindingID)) || core.ValidateGuestPortMappings(i.Ports) != nil || len(i.AccessToken) < 32 || strings.ContainsAny(i.AccessToken, "\r\n\x00") || i.DiskSizeMB != m.DiskSizeMB {
		return "", errors.New("instance violates fixed worker contract")
	}
	if i.CPUCount == m.VCPUs && i.MemoryMB == m.MemMiB {
		return BootModeSnapshotRestore, nil
	}
	if i.CPUCount < 1 || i.MemoryMB < 128 || i.DiskSizeMB < 0 {
		return "", fmt.Errorf("%w: invalid geometry (%d vCPUs, %d MiB memory, %d MiB disk)", ErrUnsupportedSpec, i.CPUCount, i.MemoryMB, i.DiskSizeMB)
	}
	// The worker's configured geometry is a template default, not a host
	// capacity promise. The actual request still goes through node admission.
	if i.CPUCount > maxFirecrackerVCPUs || i.MemoryMB > 1048576 {
		return "", fmt.Errorf("%w: cold boot exceeds host limits", ErrUnsupportedSpec)
	}
	// With SMT enabled, Firecracker accepts one vCPU or an even number of vCPUs.
	if i.CPUCount != 1 && i.CPUCount%2 != 0 {
		return "", fmt.Errorf("%w: cold boot requires one or an even number of vCPUs", ErrUnsupportedSpec)
	}
	if _, supported := f.driver.(fcColdBootDriver); !supported {
		return "", fmt.Errorf("%w: driver cannot cold boot", ErrUnsupportedSpec)
	}
	return BootModeCold, nil
}
