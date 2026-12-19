package server

import (
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestTemplateBuildLocalSlotValidation(t *testing.T) {
	fc := &templatebuild.FirecrackerBuildConfig{Helper: "/helper", Envd: "/envd", Source: "/recipe"}
	cfg := Config{Listen: "127.0.0.1:0", ManagementBodyTimeoutSeconds: 2, TemplateID: "base",
		DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 60, MaxInstances: 40, PortMin: 40000, PortMax: 40100,
		Worker: worker.Config{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 2}, APIKeySHA256: strings.Repeat("a", 64),
		TemplateBuild: &templatebuild.Config{Enabled: true, Backend: "firecracker", WorkDir: "/work", Store: templatebuild.StoreConfig{LocalDir: "/bundles"}, Firecracker: fc}}
	normalized, err := NormalizeConfigFields(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got := normalized.TemplateBuild.Firecracker
	if got.SlotMin <= cfg.MaxInstances || got.SlotMax > 32767 || got.SlotMax-got.SlotMin+1 < normalized.TemplateBuild.MaxConcurrentBuilds {
		t.Fatalf("invalid local builder slots: %+v", got)
	}
	fc.SlotMin, fc.SlotMax = 40, 41
	if _, err := NormalizeConfigFields(cfg); err == nil {
		t.Fatal("live worker and builder slots overlap at 40")
	}
	fc.SlotMin, fc.SlotMax = 41, 42
	if _, err := NormalizeConfigFields(cfg); err != nil {
		t.Fatal(err)
	}
}
