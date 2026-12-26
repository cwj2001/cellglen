package worker

import (
	"errors"
	"fmt"
	"path/filepath"
)

// BootMode identifies how to start a VM on the template's shared rootfs.
type BootMode string

const (
	BootModeSnapshotRestore BootMode = "snapshot-restore" // Pre-captured variant (~150 ms).
	BootModeCold            BootMode = "cold"             // Custom /machine-config (~500 ms).
)

// ErrUnsupportedSpec means the template cannot boot the requested geometry.
var ErrUnsupportedSpec = errors.New("unsupported runtime spec")

// RuntimeSpecRequest describes the guest and the host limits for cold boot only.
type RuntimeSpecRequest struct {
	VCPUs         int
	MemMiB        int // At least 128 MiB.
	DiskMiB       int // Zero selects the template default, not a wildcard.
	AllowColdBoot bool
	MaxVCPUs      int
	MaxMemMiB     int
}

// TemplateVariant is a machine configuration on a shared OS base.
type TemplateVariant struct {
	TemplateID             string
	BaseID                 string // Rootfs digest shared by all tiers of this template.
	VCPUs, MemMiB, DiskMiB int
	SnapshotRef            string // Empty until a snapshot has been captured.
}

// BootStrategy pairs the selected boot path with the exact guest geometry.
type BootStrategy struct {
	Mode                   BootMode
	Variant                TemplateVariant
	VCPUs, MemMiB, DiskMiB int
}

func (f *Firecracker) legacyBootTemplate() fcValidatedTemplate {
	return fcValidatedTemplate{manifest: f.validatedTemplate, cacheDir: f.template, identity: f.validatedIdentity}
}

// ResolveBootSpec performs one catalog lookup. Named registrations take
// precedence over the immutable single-template configuration.
func (f *Firecracker) ResolveBootSpec(templateID string, req RuntimeSpecRequest) (BootStrategy, error) {
	tpl, ok := f.registeredTemplate(templateID)
	if !ok {
		if len(f.templates) != 0 || f.validatedTemplate.Validate() != nil {
			return BootStrategy{}, fmt.Errorf("%w: no variants for template %q", ErrUnsupportedSpec, templateID)
		}
		tpl = f.legacyBootTemplate()
	}
	return resolveValidatedBootSpec(templateID, tpl, req)
}

// Evaluate the selected generation, even if its registration has since changed.
func resolveValidatedBootSpec(templateID string, tpl fcValidatedTemplate, req RuntimeSpecRequest) (BootStrategy, error) {
	m := tpl.manifest
	v := TemplateVariant{
		TemplateID: templateID, BaseID: m.RootfsSHA256,
		VCPUs: m.VCPUs, MemMiB: m.MemMiB, DiskMiB: m.DiskSizeMB,
	}
	if tpl.cacheDir != "" {
		v.SnapshotRef = filepath.Base(tpl.cacheDir)
	} else if m.SnapshotMemBytes > 0 {
		v.SnapshotRef = fcTemplateBasePrefix + tpl.identity
	}
	if req.DiskMiB == 0 {
		req.DiskMiB = v.DiskMiB
	}
	return ResolveBootStrategy(templateID, req, []TemplateVariant{v})
}

// ResolveBootStrategy prefers the first exact snapshot, falling back to a cold
// boot on the same base only when the request and host limits permit it.
func ResolveBootStrategy(templateID string, req RuntimeSpecRequest, variants []TemplateVariant) (BootStrategy, error) {
	if templateID == "" {
		return BootStrategy{}, fmt.Errorf("%w: empty template ID", ErrUnsupportedSpec)
	}
	if req.VCPUs < 1 || req.MemMiB < 128 || req.DiskMiB < 0 {
		return BootStrategy{}, fmt.Errorf("%w: invalid geometry (%d vCPUs, %d MiB memory, %d MiB disk)",
			ErrUnsupportedSpec, req.VCPUs, req.MemMiB, req.DiskMiB)
	}

	// Keep scanning after a match: even uncaptured tiers must agree on the base.
	var base, snapshot *TemplateVariant
	for i := range variants {
		v := &variants[i]
		if v.TemplateID != templateID {
			continue
		}
		if base == nil {
			base = v
		} else if v.BaseID != base.BaseID {
			return BootStrategy{}, fmt.Errorf("%w: conflicting bases for template %q", ErrUnsupportedSpec, templateID)
		}
		if snapshot == nil && v.SnapshotRef != "" && v.VCPUs == req.VCPUs &&
			v.MemMiB == req.MemMiB && v.DiskMiB == req.DiskMiB {
			snapshot = v
		}
	}
	if base == nil {
		return BootStrategy{}, fmt.Errorf("%w: no variants for template %q", ErrUnsupportedSpec, templateID)
	}

	strategy := BootStrategy{VCPUs: req.VCPUs, MemMiB: req.MemMiB, DiskMiB: req.DiskMiB}
	if snapshot != nil {
		strategy.Mode = BootModeSnapshotRestore
		strategy.Variant = *snapshot
		return strategy, nil
	}

	if !req.AllowColdBoot {
		return BootStrategy{}, fmt.Errorf("%w: no matching snapshot and cold boot disabled", ErrUnsupportedSpec)
	}
	if req.VCPUs > req.MaxVCPUs || req.MemMiB > req.MaxMemMiB {
		return BootStrategy{}, fmt.Errorf("%w: cold boot exceeds host limits", ErrUnsupportedSpec)
	}
	// With SMT enabled, Firecracker accepts one vCPU or an even number of vCPUs.
	if req.VCPUs != 1 && req.VCPUs%2 != 0 {
		return BootStrategy{}, fmt.Errorf("%w: cold boot requires one or an even number of vCPUs", ErrUnsupportedSpec)
	}

	strategy.Mode = BootModeCold
	strategy.Variant = TemplateVariant{
		TemplateID: templateID,
		BaseID:     base.BaseID,
		VCPUs:      req.VCPUs,
		MemMiB:     req.MemMiB,
		DiskMiB:    req.DiskMiB,
	}
	return strategy, nil
}
