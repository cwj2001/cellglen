package checkpointstore

import (
	"cmp"
	"context"
	"slices"
	"strings"
)

// RestoreFidelity describes how much checkpoint state a host can restore.
type RestoreFidelity string

const (
	// FidelityMemory resumes the full VM memory snapshot.
	FidelityMemory RestoreFidelity = "memory"
	// FidelityRootfs cold boots from the persisted rootfs diff.
	FidelityRootfs RestoreFidelity = "rootfs"
	// FidelityVolumesOnly cold boots a fresh template with the persistent volumes.
	FidelityVolumesOnly RestoreFidelity = "volumes_only"
)

// DowngradeReason identifies a condition that prevents a higher-fidelity restore.
type DowngradeReason string

const (
	// ReasonNone indicates that no downgrade was necessary.
	ReasonNone DowngradeReason = ""
	// ReasonSnapshotMissing means the checkpoint has no memory snapshot.
	ReasonSnapshotMissing DowngradeReason = "snapshot_missing"
	// ReasonSnapshotFormatMismatch means the host cannot read the snapshot format.
	ReasonSnapshotFormatMismatch DowngradeReason = "snapshot_format_mismatch"
	// ReasonCPUArchMismatch blocks both VM resume and booting the saved rootfs.
	ReasonCPUArchMismatch DowngradeReason = "cpu_arch_mismatch"
	// ReasonCPUFeaturesMismatch indicates a different guest CPU feature set.
	ReasonCPUFeaturesMismatch DowngradeReason = "cpu_features_mismatch"
	// ReasonVMMEngineMismatch indicates a different VMM binary.
	ReasonVMMEngineMismatch DowngradeReason = "vmm_engine_mismatch"
	// ReasonFirmwareMismatch indicates different VM firmware.
	ReasonFirmwareMismatch DowngradeReason = "firmware_mismatch"
	// ReasonTemplateABIMismatch means the guest must run init again.
	ReasonTemplateABIMismatch DowngradeReason = "template_abi_mismatch"
	// ReasonRootfsMissing means the checkpoint has no rootfs diff.
	ReasonRootfsMissing DowngradeReason = "rootfs_missing"
	// ReasonRootfsFormatMismatch means the host cannot read the diff format.
	ReasonRootfsFormatMismatch DowngradeReason = "rootfs_format_mismatch"
	// ReasonRootfsBaseMismatch means the exact base image for the diff is unavailable.
	ReasonRootfsBaseMismatch DowngradeReason = "rootfs_base_mismatch"
)

// ManifestV2 holds the checkpoint facts needed to select a restore tier.
type ManifestV2 struct {
	Architecture          string   `json:"architecture"`
	SnapshotFormatVersion string   `json:"snapshotFormatVersion"`
	CPUTemplate           string   `json:"cpuTemplate"` // Guest CPU feature fingerprint.
	EngineSHA256          string   `json:"engineSHA256"`
	FirmwareSHA256        string   `json:"firmwareSHA256"`
	TemplateID            string   `json:"templateID"`
	TemplateABI           string   `json:"templateABI"`
	HasMemorySnapshot     bool     `json:"hasMemorySnapshot"`
	HasRootfsDiff         bool     `json:"hasRootfsDiff"`
	RootfsFormatVersion   string   `json:"rootfsFormatVersion"`
	RootfsBaseSHA256      string   `json:"rootfsBaseSHA256"`
	Volumes               []string `json:"volumes"`
}

// RuntimeABI describes the target host's compatibility and available base images.
type RuntimeABI struct {
	Architecture             string   `json:"architecture"`
	SupportedSnapshotFormats []string `json:"supportedSnapshotFormats"`
	CPUTemplate              string   `json:"cpuTemplate"`
	EngineSHA256             string   `json:"engineSHA256"`
	FirmwareSHA256           string   `json:"firmwareSHA256"`
	TemplateABI              string   `json:"templateABI"`
	SupportedRootfsFormats   []string `json:"supportedRootfsFormats"`
	AvailableRootfsBases     []string `json:"availableRootfsBases"`
}

// RestorePlan records the best available tier, its blockers in priority order,
// and an independent copy of the persistent volume IDs for any tier.
type RestorePlan struct {
	Fidelity RestoreFidelity   `json:"fidelity"`
	Reasons  []DowngradeReason `json:"reasons"`
	Volumes  []string          `json:"volumes"`
}

// Downgraded reports whether restoring requires a cold boot.
func (p RestorePlan) Downgraded() bool {
	return p.Fidelity != FidelityMemory
}

// PrimaryReason returns the first blocker, or ReasonNone for a full restore.
func (p RestorePlan) PrimaryReason() DowngradeReason {
	if len(p.Reasons) == 0 {
		return ReasonNone
	}
	return p.Reasons[0]
}

// PlanRestoreFidelity checks an active checkpoint and selects a restore tier
// without downloading its archives or probing the target host.
func (s *Store) PlanRestoreFidelity(ctx context.Context, receipt Receipt, abi RuntimeABI) (RestorePlan, error) {
	m, spec, err := s.inspectReceipt(ctx, receipt)
	if err != nil {
		return RestorePlan{}, err
	}
	meta := spec.Metadata
	mv2 := ManifestV2{
		Architecture:          m.Runtime.Architecture,
		SnapshotFormatVersion: m.Runtime.Format,
		CPUTemplate:           meta["cpuTemplate"],
		EngineSHA256:          m.Runtime.EngineSHA256,
		FirmwareSHA256:        m.Runtime.FirmwareSHA256,
		TemplateID:            spec.TemplateID,
		TemplateABI:           cmp.Or(meta["templateABI"], m.Runtime.EnvdSHA256),
		HasMemorySnapshot:     m.Runtime.RAMBytes > 0 && meta["hasMemorySnapshot"] != "false",
		HasRootfsDiff:         m.Runtime.DiskSizeMB > 0 && meta["hasRootfsDiff"] != "false",
		RootfsFormatVersion:   cmp.Or(meta["rootfsFormatVersion"], m.Runtime.Format),
		RootfsBaseSHA256:      meta["rootfsBaseSHA256"],
	}
	effectiveABI := abi
	if mv2.RootfsBaseSHA256 == "" {
		if m.BaseArchive != nil {
			mv2.RootfsBaseSHA256 = m.BaseArchive.SHA256
		} else {
			// A self-contained full archive has no external base dependency.
			effectiveABI.AvailableRootfsBases = slices.Concat(abi.AvailableRootfsBases, []string{""})
		}
	}
	if raw := strings.TrimSpace(meta["volumes"]); raw != "" {
		for item := range strings.SplitSeq(raw, ",") {
			if id := strings.TrimSpace(item); id != "" {
				mv2.Volumes = append(mv2.Volumes, id)
			}
		}
	} else if spec.StorageMode != "" && spec.StorageMode != "none" && spec.StorageBindingID != "" {
		mv2.Volumes = []string{spec.StorageBindingID}
	}
	return ResolveRestoreFidelity(mv2, effectiveABI), nil
}

// ResolveRestoreFidelity selects the highest usable tier without probing the host.
// It reports memory blockers before rootfs blockers and skips compatibility
// checks for missing artifacts. A cold boot reruns init, so a template ABI
// change is safe, but binaries in the saved rootfs still require the same arch.
func ResolveRestoreFidelity(manifest ManifestV2, host RuntimeABI) RestorePlan {
	plan := RestorePlan{Fidelity: FidelityMemory, Volumes: slices.Clone(manifest.Volumes)}
	if !manifest.HasMemorySnapshot {
		plan.Reasons = append(plan.Reasons, ReasonSnapshotMissing)
	} else if !slices.Contains(host.SupportedSnapshotFormats, manifest.SnapshotFormatVersion) {
		plan.Reasons = append(plan.Reasons, ReasonSnapshotFormatMismatch)
	}

	// Architecture is shared by both tiers; report the mismatch only once.
	archMatches := manifest.Architecture == host.Architecture
	if !archMatches && (manifest.HasMemorySnapshot || manifest.HasRootfsDiff) {
		plan.Reasons = append(plan.Reasons, ReasonCPUArchMismatch)
	}
	if manifest.HasMemorySnapshot {
		if manifest.CPUTemplate != host.CPUTemplate {
			plan.Reasons = append(plan.Reasons, ReasonCPUFeaturesMismatch)
		}
		if manifest.EngineSHA256 != host.EngineSHA256 {
			plan.Reasons = append(plan.Reasons, ReasonVMMEngineMismatch)
		}
		if manifest.FirmwareSHA256 != host.FirmwareSHA256 {
			plan.Reasons = append(plan.Reasons, ReasonFirmwareMismatch)
		}
		if manifest.TemplateABI != host.TemplateABI {
			plan.Reasons = append(plan.Reasons, ReasonTemplateABIMismatch)
		}
	}
	if len(plan.Reasons) == 0 {
		return plan
	}

	plan.Fidelity = FidelityVolumesOnly
	if !manifest.HasRootfsDiff {
		plan.Reasons = append(plan.Reasons, ReasonRootfsMissing)
		return plan
	}
	formatSupported := slices.Contains(host.SupportedRootfsFormats, manifest.RootfsFormatVersion)
	if !formatSupported {
		plan.Reasons = append(plan.Reasons, ReasonRootfsFormatMismatch)
	}
	baseAvailable := slices.Contains(host.AvailableRootfsBases, manifest.RootfsBaseSHA256)
	if !baseAvailable {
		plan.Reasons = append(plan.Reasons, ReasonRootfsBaseMismatch)
	}
	if archMatches && formatSupported && baseAvailable {
		plan.Fidelity = FidelityRootfs
	}
	return plan
}
