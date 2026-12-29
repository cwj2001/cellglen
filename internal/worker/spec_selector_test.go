package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type fcSpecDriver struct {
	*fcCycleDriver
	machine  firecracker.Machine
	disk     string
	bootArgs string
}

func (d *fcSpecDriver) Boot(_ context.Context, _ string, m firecracker.Machine, disk string, _ fcNetwork, _ RuntimeCPUPlacement, bootArgs string) (fcRun, error) {
	d.machine, d.disk, d.bootArgs = m, disk, bootArgs
	return d.start()
}

func TestFirecrackerProvisionCustomGeometryColdBoots(t *testing.T) {
	f, cycle, i := fcCycleFixture(t)
	ctx := t.Context()
	fcMust(t, f.Remove(ctx, i))
	driver := &fcSpecDriver{fcCycleDriver: cycle}
	f.driver = driver
	f.validatedTemplate.Init = fctemplate.OCIInit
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
	if driver.bootArgs != fctemplate.OCIBootArgs {
		t.Fatalf("custom geometry boot passed %q, want OCI kernel arguments", driver.bootArgs)
	}
	if _, err := f.readVMOrigin(i.ID); !os.IsNotExist(err) {
		t.Fatal("cold boot retained template memory as its origin")
	}
	fcMust(t, f.Remove(ctx, i))
}

func TestInstanceBootModeSingleTemplateGeometry(t *testing.T) {
	spec := TemplateConfig{ID: "linux", CPUCount: 2, MemoryMB: 512, DiskSizeMB: 8}
	m := fctemplate.Manifest{VCPUs: spec.CPUCount, MemMiB: spec.MemoryMB, DiskSizeMB: spec.DiskSizeMB}
	tpl := fcValidatedTemplate{manifest: m}
	f := &Firecracker{w: &Worker{config: Config{Templates: []TemplateConfig{spec}}}, driver: new(fcSpecDriver)}
	for _, tc := range []struct {
		name              string
		cpu, memory, disk int
		mode              BootMode
	}{
		{"exact snapshot", 2, 512, 8, BootModeSnapshotRestore},
		{"different CPU count", 4, 512, 8, BootModeCold},
		{"different memory", 2, 1024, 8, BootModeCold},
		{"one vCPU with minimum memory", 1, 128, 8, BootModeCold},
		{"at host limits", maxFirecrackerVCPUs, 1048576, 8, BootModeCold},
		{"over CPU limit", maxFirecrackerVCPUs + 2, 512, 8, ""},
		{"over memory limit", 2, 1048577, 8, ""},
		{"odd CPU count with SMT", 3, 512, 8, ""},
		{"zero CPUs", 0, 512, 8, ""},
		{"memory below minimum", 2, 127, 8, ""},
		{"different disk", 2, 512, 9, ""},
		{"zero disk is not a wildcard", 2, 512, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := dynamicFCInstance(spec)
			i.CPUCount, i.MemoryMB, i.DiskSizeMB = tc.cpu, tc.memory, tc.disk
			mode, err := f.instanceBootMode(i, tpl, true)
			if tc.mode == "" {
				if err == nil || mode != "" || tc.disk == spec.DiskSizeMB && !errors.Is(err, ErrUnsupportedSpec) {
					t.Fatalf("unsupported geometry: mode=%s err=%v", mode, err)
				}
			} else if err != nil || mode != tc.mode {
				t.Fatalf("mode=%s err=%v, want %s", mode, err, tc.mode)
			}
		})
	}
}

func TestInstanceBootModeCannotColdBootWithoutDriverSupport(t *testing.T) {
	spec := TemplateConfig{ID: "linux", CPUCount: 2, MemoryMB: 512, DiskSizeMB: 8}
	f := &Firecracker{w: &Worker{}, validatedTemplate: fctemplate.Manifest{VCPUs: 2, MemMiB: 512, DiskSizeMB: 8}}
	i := dynamicFCInstance(spec)
	mode, err := f.instanceBootMode(i, fcValidatedTemplate{}, false)
	if err != nil || mode != BootModeSnapshotRestore {
		t.Fatalf("legacy exact snapshot refused: mode=%s err=%v", mode, err)
	}
	i.MemoryMB++
	if _, err = f.instanceBootMode(i, fcValidatedTemplate{}, false); !errors.Is(err, ErrUnsupportedSpec) {
		t.Fatalf("driver without cold boot accepted custom geometry: %v", err)
	}
}

func TestInstanceBootModeUsesPinnedGenerationAfterUnregister(t *testing.T) {
	f := dynamicFirecrackerFixture(t, false)
	f.driver = new(fcSpecDriver)
	spec, _ := dynamicFCTemplate(t, f, "online")
	_, err := f.RegisterTemplate(t.Context(), spec)
	fcMust(t, err)
	tpl, ok := f.pinTemplate(spec.ID)
	if !ok {
		t.Fatal("missing registered template")
	}
	defer f.releaseTemplate(tpl.cache)

	fcMust(t, f.UnregisterTemplate(spec.ID))
	i := dynamicFCInstance(spec)
	if err := f.validateInstance(i); err == nil {
		t.Fatal("new admission accepted an unregistered template")
	}
	i.MemoryMB *= 2
	if mode, err := f.instanceBootMode(i, tpl, true); err != nil || mode != BootModeCold {
		t.Fatalf("pinned generation changed after unregister: mode=%s err=%v", mode, err)
	}
}
