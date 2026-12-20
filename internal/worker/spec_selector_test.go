package worker

import (
	"errors"
	"testing"
)

func TestSpecSelectorSnapshot(t *testing.T) {
	tiers := []TemplateVariant{
		{TemplateID: "linux", BaseID: "rootfs", VCPUs: 2, MemMiB: 4096, SnapshotRef: "2c4G"},
		{TemplateID: "linux", BaseID: "rootfs", VCPUs: 4, MemMiB: 8192, SnapshotRef: "4c8G"},
		{TemplateID: "linux", BaseID: "rootfs", VCPUs: 6, MemMiB: 12288, SnapshotRef: "6c12G"},
		{TemplateID: "linux", BaseID: "rootfs", VCPUs: 2, MemMiB: 4096, DiskMiB: 8192, SnapshotRef: "2c4G-large-disk"},
	}
	variants := []TemplateVariant{
		{TemplateID: "other", BaseID: "other-rootfs", VCPUs: 2, MemMiB: 4096, SnapshotRef: "other"},
		{TemplateID: "linux", BaseID: "rootfs", VCPUs: 2, MemMiB: 4096},
		tiers[0], tiers[1], tiers[2], tiers[3],
		{TemplateID: "linux", BaseID: "rootfs", VCPUs: 2, MemMiB: 4096, SnapshotRef: "duplicate"},
	}
	for _, tier := range tiers {
		t.Run(tier.SnapshotRef, func(t *testing.T) {
			req := RuntimeSpecRequest{VCPUs: tier.VCPUs, MemMiB: tier.MemMiB, DiskMiB: tier.DiskMiB}
			got, err := ResolveBootStrategy("linux", req, variants)
			if err != nil {
				t.Fatal(err)
			}
			want := BootStrategy{
				Mode: BootModeSnapshotRestore, Variant: tier,
				VCPUs: tier.VCPUs, MemMiB: tier.MemMiB, DiskMiB: tier.DiskMiB,
			}
			if got != want {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}
}

func TestSpecSelectorColdBoot(t *testing.T) {
	variants := []TemplateVariant{
		{TemplateID: "other", BaseID: "other-rootfs", VCPUs: 4, MemMiB: 8192, SnapshotRef: "other"},
		{TemplateID: "linux", BaseID: "rootfs", VCPUs: 2, MemMiB: 4096, DiskMiB: 8192, SnapshotRef: "captured"},
		{TemplateID: "linux", BaseID: "rootfs", VCPUs: 4, MemMiB: 8192},
	}
	for _, tc := range []struct {
		name               string
		cpus, memory, disk int
	}{
		{"uncaptured variant", 4, 8192, 0},
		{"different disk", 2, 4096, 16384},
		{"default disk is not a wildcard", 2, 4096, 0},
		{"different memory", 2, 8192, 8192},
		{"different CPU count", 4, 4096, 8192},
		{"at host limits", 8, 16384, 0},
		{"minimum guest", 1, 128, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := RuntimeSpecRequest{
				VCPUs: tc.cpus, MemMiB: tc.memory, DiskMiB: tc.disk,
				AllowColdBoot: true, MaxVCPUs: 8, MaxMemMiB: 16384,
			}
			got, err := ResolveBootStrategy("linux", req, variants)
			if err != nil {
				t.Fatal(err)
			}
			want := BootStrategy{
				Mode: BootModeCold, VCPUs: tc.cpus, MemMiB: tc.memory, DiskMiB: tc.disk,
				Variant: TemplateVariant{
					TemplateID: "linux", BaseID: "rootfs",
					VCPUs: tc.cpus, MemMiB: tc.memory, DiskMiB: tc.disk,
				},
			}
			if got != want {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}
}

func TestSpecSelectorUnsupportedRequest(t *testing.T) {
	variants := []TemplateVariant{{TemplateID: "linux", BaseID: "rootfs", VCPUs: 2, MemMiB: 4096, SnapshotRef: "small"}}
	for _, tc := range []struct {
		name string
		req  RuntimeSpecRequest
	}{
		{"cold disabled", RuntimeSpecRequest{VCPUs: 4, MemMiB: 8192, MaxVCPUs: 8, MaxMemMiB: 16384}},
		{"CPU limit", RuntimeSpecRequest{VCPUs: 6, MemMiB: 8192, AllowColdBoot: true, MaxVCPUs: 4, MaxMemMiB: 8192}},
		{"memory limit", RuntimeSpecRequest{VCPUs: 4, MemMiB: 8193, AllowColdBoot: true, MaxVCPUs: 4, MaxMemMiB: 8192}},
		{"no CPU limit", RuntimeSpecRequest{VCPUs: 4, MemMiB: 8192, AllowColdBoot: true, MaxMemMiB: 8192}},
		{"no memory limit", RuntimeSpecRequest{VCPUs: 4, MemMiB: 8192, AllowColdBoot: true, MaxVCPUs: 4}},
		{"odd CPUs", RuntimeSpecRequest{VCPUs: 3, MemMiB: 8192, AllowColdBoot: true, MaxVCPUs: 4, MaxMemMiB: 8192}},
		{"zero CPUs", RuntimeSpecRequest{VCPUs: 0, MemMiB: 8192, AllowColdBoot: true, MaxVCPUs: 4, MaxMemMiB: 8192}},
		{"tiny memory", RuntimeSpecRequest{VCPUs: 4, MemMiB: 127, AllowColdBoot: true, MaxVCPUs: 4, MaxMemMiB: 8192}},
		{"negative disk", RuntimeSpecRequest{VCPUs: 4, MemMiB: 8192, DiskMiB: -1, AllowColdBoot: true, MaxVCPUs: 4, MaxMemMiB: 8192}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ResolveBootStrategy("linux", tc.req, variants)
			if !errors.Is(err, ErrUnsupportedSpec) {
				t.Fatalf("got %v, want ErrUnsupportedSpec", err)
			}
		})
	}
}

func TestSpecSelectorUnsupportedTemplate(t *testing.T) {
	req := RuntimeSpecRequest{VCPUs: 2, MemMiB: 4096, AllowColdBoot: true, MaxVCPUs: 4, MaxMemMiB: 8192}
	match := TemplateVariant{TemplateID: "linux", BaseID: "rootfs", VCPUs: 2, MemMiB: 4096, SnapshotRef: "small"}
	conflict := TemplateVariant{TemplateID: "linux", BaseID: "different", VCPUs: 4, MemMiB: 8192}
	for _, tc := range []struct {
		name       string
		templateID string
		variants   []TemplateVariant
	}{
		{"empty template ID", "", []TemplateVariant{{TemplateID: "", BaseID: "rootfs"}}},
		{"no variants", "linux", nil},
		{"other template only", "other", []TemplateVariant{match}},
		{"conflicting base after exact match", "linux", []TemplateVariant{match, conflict}},
		{"conflicting bases on cold boot", "linux", []TemplateVariant{conflict, {TemplateID: "linux", BaseID: "rootfs"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ResolveBootStrategy(tc.templateID, req, tc.variants)
			if !errors.Is(err, ErrUnsupportedSpec) {
				t.Fatalf("got %v, want ErrUnsupportedSpec", err)
			}
		})
	}
}
