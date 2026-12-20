package checkpointstore

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestResolveRestoreFidelity(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*ManifestV2, *RuntimeABI)
		want    RestoreFidelity
		reasons []DowngradeReason
	}{
		{name: "full match", want: FidelityMemory},
		{
			name:   "memory does not require a rootfs diff",
			change: func(m *ManifestV2, _ *RuntimeABI) { m.HasRootfsDiff = false },
			want:   FidelityMemory,
		},
		{
			name:    "missing snapshot",
			change:  func(m *ManifestV2, _ *RuntimeABI) { m.HasMemorySnapshot = false },
			want:    FidelityRootfs,
			reasons: []DowngradeReason{ReasonSnapshotMissing},
		},
		{
			name:    "unsupported snapshot format",
			change:  func(m *ManifestV2, _ *RuntimeABI) { m.SnapshotFormatVersion = "3.0" },
			want:    FidelityRootfs,
			reasons: []DowngradeReason{ReasonSnapshotFormatMismatch},
		},
		{
			name:    "CPU features",
			change:  func(_ *ManifestV2, h *RuntimeABI) { h.CPUTemplate = "T2" },
			want:    FidelityRootfs,
			reasons: []DowngradeReason{ReasonCPUFeaturesMismatch},
		},
		{
			name:    "engine",
			change:  func(_ *ManifestV2, h *RuntimeABI) { h.EngineSHA256 = "other-engine" },
			want:    FidelityRootfs,
			reasons: []DowngradeReason{ReasonVMMEngineMismatch},
		},
		{
			name:    "firmware",
			change:  func(_ *ManifestV2, h *RuntimeABI) { h.FirmwareSHA256 = "other-firmware" },
			want:    FidelityRootfs,
			reasons: []DowngradeReason{ReasonFirmwareMismatch},
		},
		{
			name:    "template ABI change permits cold boot",
			change:  func(_ *ManifestV2, h *RuntimeABI) { h.TemplateABI = "v2" },
			want:    FidelityRootfs,
			reasons: []DowngradeReason{ReasonTemplateABIMismatch},
		},
		{
			name:    "architecture blocks both tiers once",
			change:  func(_ *ManifestV2, h *RuntimeABI) { h.Architecture = "aarch64" },
			want:    FidelityVolumesOnly,
			reasons: []DowngradeReason{ReasonCPUArchMismatch},
		},
		{
			name: "architecture still blocks rootfs without memory",
			change: func(m *ManifestV2, h *RuntimeABI) {
				m.HasMemorySnapshot = false
				h.Architecture = "aarch64"
			},
			want:    FidelityVolumesOnly,
			reasons: []DowngradeReason{ReasonSnapshotMissing, ReasonCPUArchMismatch},
		},
		{
			name: "missing diff",
			change: func(m *ManifestV2, h *RuntimeABI) {
				h.TemplateABI = "v2"
				m.HasRootfsDiff = false
			},
			want:    FidelityVolumesOnly,
			reasons: []DowngradeReason{ReasonTemplateABIMismatch, ReasonRootfsMissing},
		},
		{
			name: "unsupported rootfs format",
			change: func(m *ManifestV2, _ *RuntimeABI) {
				m.HasMemorySnapshot = false
				m.RootfsFormatVersion = "diff-v3"
			},
			want:    FidelityVolumesOnly,
			reasons: []DowngradeReason{ReasonSnapshotMissing, ReasonRootfsFormatMismatch},
		},
		{
			name: "unavailable rootfs base",
			change: func(m *ManifestV2, _ *RuntimeABI) {
				m.HasMemorySnapshot = false
				m.RootfsBaseSHA256 = "unavailable"
			},
			want:    FidelityVolumesOnly,
			reasons: []DowngradeReason{ReasonSnapshotMissing, ReasonRootfsBaseMismatch},
		},
		{
			name:   "all incompatibilities in priority order",
			change: func(_ *ManifestV2, h *RuntimeABI) { *h = RuntimeABI{} },
			want:   FidelityVolumesOnly,
			reasons: []DowngradeReason{
				"snapshot_format_mismatch", "cpu_arch_mismatch", "cpu_features_mismatch",
				"vmm_engine_mismatch", "firmware_mismatch", "template_abi_mismatch",
				"rootfs_format_mismatch", "rootfs_base_mismatch",
			},
		},
		{
			name:    "zero values",
			change:  func(m *ManifestV2, h *RuntimeABI) { *m, *h = ManifestV2{}, RuntimeABI{} },
			want:    FidelityVolumesOnly,
			reasons: []DowngradeReason{ReasonSnapshotMissing, ReasonRootfsMissing},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := ManifestV2{
				Architecture: "x86_64", SnapshotFormatVersion: "2.0", CPUTemplate: "C3",
				EngineSHA256: "engine", FirmwareSHA256: "firmware", TemplateID: "linux", TemplateABI: "v1",
				HasMemorySnapshot: true, HasRootfsDiff: true, RootfsFormatVersion: "diff-v2",
				RootfsBaseSHA256: "base", Volumes: []string{"vol-b", "vol-a"},
			}
			h := RuntimeABI{
				Architecture: m.Architecture, CPUTemplate: m.CPUTemplate, EngineSHA256: m.EngineSHA256,
				FirmwareSHA256: m.FirmwareSHA256, TemplateABI: m.TemplateABI,
				SupportedSnapshotFormats: []string{"1.0", m.SnapshotFormatVersion},
				SupportedRootfsFormats:   []string{"diff-v1", m.RootfsFormatVersion},
				AvailableRootfsBases:     []string{"other-base", m.RootfsBaseSHA256},
			}
			if tc.change != nil {
				tc.change(&m, &h)
			}
			volumes := slices.Clone(m.Volumes)
			plan := ResolveRestoreFidelity(m, h)
			if plan.Fidelity != tc.want || !slices.Equal(plan.Reasons, tc.reasons) {
				t.Fatalf("got %s %v, want %s %v", plan.Fidelity, plan.Reasons, tc.want, tc.reasons)
			}
			primary := ReasonNone
			if len(tc.reasons) > 0 {
				primary = tc.reasons[0]
			}
			if plan.Downgraded() != (tc.want != FidelityMemory) || plan.PrimaryReason() != primary {
				t.Errorf("downgraded=%t, primary=%q for %s %v", plan.Downgraded(), plan.PrimaryReason(), tc.want, tc.reasons)
			}
			if !slices.Equal(plan.Volumes, volumes) {
				t.Fatalf("volumes = %v, want %v", plan.Volumes, volumes)
			}
			if len(plan.Volumes) > 0 {
				plan.Volumes[0] = "changed"
				if !slices.Equal(m.Volumes, volumes) {
					t.Errorf("plan mutation changed manifest volumes to %v", m.Volumes)
				}
			}
		})
	}
}

func TestResolveRestoreFidelityPlanJSON(t *testing.T) {
	plan := ResolveRestoreFidelity(ManifestV2{Volumes: []string{"data"}}, RuntimeABI{})
	data, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if string(fields["fidelity"]) != `"volumes_only"` || string(fields["reasons"]) != `["snapshot_missing","rootfs_missing"]` || string(fields["volumes"]) != `["data"]` {
		t.Fatalf("unexpected restore plan JSON: %s", data)
	}
	var decoded RestorePlan
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Fidelity != plan.Fidelity || !slices.Equal(decoded.Reasons, plan.Reasons) || !slices.Equal(decoded.Volumes, plan.Volumes) {
		t.Fatalf("round trip: got %+v, want %+v", decoded, plan)
	}
}
