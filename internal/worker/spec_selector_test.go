package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type fcSpecDriver struct {
	*fcCycleDriver
	machine firecracker.Machine
	disk    string
}

func (d *fcSpecDriver) Boot(_ context.Context, _ string, m firecracker.Machine, disk string, _ fcNetwork, _ RuntimeCPUPlacement) (fcRun, error) {
	d.machine, d.disk = m, disk
	return d.start()
}

func TestFirecrackerProvisionCustomGeometryColdBoots(t *testing.T) {
	f, cycle, i := fcCycleFixture(t)
	ctx := t.Context()
	fcMust(t, f.Remove(ctx, i))
	driver := &fcSpecDriver{fcCycleDriver: cycle}
	f.driver = driver
	i.CPUCount, i.MemoryMB = 3, 256
	if _, err := f.Provision(ctx, i, core.Storage{}); !errors.Is(err, ErrUnsupportedSpec) || driver.disk != "" {
		t.Fatalf("odd vCPU count reached boot: %v", err)
	}
	i.CPUCount = 2
	// A cold boot must not open or attach template RAM, even in UFFD mode.
	t.Setenv(firecracker.MemBackendEnv, "Uffd")
	fcMust(t, os.Remove(filepath.Join(f.template, "snapshot.mem")))
	_, err := f.Provision(ctx, i, core.Storage{})
	fcMust(t, err)
	if driver.machine.VCPUs != 2 || driver.machine.MemoryMiB != 256 || driver.disk != filepath.Join(f.vmDir(i.ID), "rootfs.ext4") || cycle.process == nil {
		t.Fatalf("wrong machine: %+v, disk=%q", driver.machine, driver.disk)
	}
	if _, err := f.readVMOrigin(i.ID); !os.IsNotExist(err) {
		t.Fatal("cold boot retained template memory as its origin")
	}
	fcMust(t, f.Remove(ctx, i))
}

func TestFirecrackerResolveBootSpec(t *testing.T) {
	_, m := fcTemplateFixture(t, 2)
	f := &Firecracker{validatedTemplate: m, validatedIdentity: "legacy"}
	req := RuntimeSpecRequest{VCPUs: m.VCPUs, MemMiB: m.MemMiB}
	exact := TemplateVariant{TemplateID: "linux", BaseID: m.RootfsSHA256, VCPUs: m.VCPUs, MemMiB: m.MemMiB, DiskMiB: m.DiskSizeMB, SnapshotRef: "template-legacy"}
	check := func(req RuntimeSpecRequest, mode BootMode, want TemplateVariant, extra ...TemplateVariant) {
		t.Helper()
		got, err := f.ResolveBootSpec("linux", req, extra...)
		fcMust(t, err)
		if got.Mode != mode || got.Variant != want || got.VCPUs != want.VCPUs || got.MemMiB != want.MemMiB || got.DiskMiB != want.DiskMiB {
			t.Fatalf("got %+v, want %s on %+v", got, mode, want)
		}
	}
	check(req, BootModeSnapshotRestore, exact)
	// A named online variant must replace, not conflict with, the fallback.
	f.validatedTemplate.RootfsSHA256 = digestBytes([]byte("other base"))
	f.dynamicTemplates = map[string]fcValidatedTemplate{"linux": {id: "linux", manifest: m, cacheDir: "/cache/template-linux"}}
	exact.SnapshotRef = "template-linux"
	check(req, BootModeSnapshotRestore, exact, TemplateVariant{TemplateID: "other"})
	f.templates, f.dynamicTemplates = f.dynamicTemplates, nil
	tier := TemplateVariant{TemplateID: "linux", BaseID: m.RootfsSHA256, VCPUs: 2, MemMiB: 1024, DiskMiB: m.DiskSizeMB, SnapshotRef: "tier"}
	req.VCPUs, req.MemMiB = tier.VCPUs, tier.MemMiB
	check(req, BootModeSnapshotRestore, tier, tier)
	tier.DiskMiB = 0
	check(req, BootModeSnapshotRestore, tier, tier)
	if _, err := f.ResolveBootSpec("linux", req); !errors.Is(err, ErrUnsupportedSpec) {
		t.Fatalf("uncaptured spec: %v", err)
	}
	req.AllowColdBoot, req.MaxVCPUs, req.MaxMemMiB = true, 4, 2048
	cold := tier
	cold.DiskMiB, cold.SnapshotRef = m.DiskSizeMB, ""
	check(req, BootModeCold, cold)
	req.DiskMiB, cold.DiskMiB = 8, 8
	check(req, BootModeCold, cold, tier)
	if _, err := f.ResolveBootSpec("unknown", req); !errors.Is(err, ErrUnsupportedSpec) {
		t.Fatalf("multi-template catalog used legacy fallback: %v", err)
	}
	tier.BaseID = "other"
	if _, err := f.ResolveBootSpec("linux", RuntimeSpecRequest{VCPUs: m.VCPUs, MemMiB: m.MemMiB, DiskMiB: m.DiskSizeMB}, tier); !errors.Is(err, ErrUnsupportedSpec) {
		t.Fatalf("conflicting base after an exact match: %v", err)
	}
}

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
