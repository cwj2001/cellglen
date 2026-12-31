package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestControllerOnlyStartupReapsFirecrackerBuilders(t *testing.T) {
	home := t.TempDir()
	original := templatebuild.LoadBuilderJailConfig
	t.Cleanup(func() { templatebuild.LoadBuilderJailConfig = original })
	templatebuild.LoadBuilderJailConfig = func(string) (firecracker.JailConfig, error) {
		return firecracker.JailConfig{Home: home, Slots: 8, NodeUID: os.Getuid()}, nil
	}
	lease, err := firecracker.ReserveBuildSlot(home, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	for _, dir := range []string{"vms", "snapshots"} {
		if err := os.MkdirAll(filepath.Join(home, dir, "template-builder-orphan"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
	t.Setenv("PATH", home)
	t.Setenv("CLEANUP_LOG", filepath.Join(home, "cleanup.log"))
	if err := os.WriteFile(filepath.Join(home, "sudo"), []byte(`#!/bin/sh
case "$*" in
"-n /builder-helper list")
    echo '[{"id":"template-builder-orphan","slot":8,"alive":true,"executionStarted":true,"standbyState":""},{"id":"template-builder-live","slot":7,"alive":true,"executionStarted":true,"standbyState":""}]' ;;
"-n /builder-helper status --id template-builder-orphan --slot 8") echo '{"slot":8}' ;;
"-n /builder-helper "*" --id template-builder-orphan --slot 8") echo "$3" >> "$CLEANUP_LOG" ;;
*) exit 1 ;;
esac
`), 0700); err != nil {
		t.Fatal(err)
	}

	// Leave the range automatic: the controller owns the top of its own jail,
	// not the remote worker's home or the controller's metadata directory.
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(cfg *Config) {
		cfg.TemplateBuild = &templatebuild.Config{
			Enabled: true, Backend: "firecracker", WorkDir: t.TempDir(),
			Store:       templatebuild.StoreConfig{LocalDir: t.TempDir()},
			Firecracker: &templatebuild.FirecrackerBuildConfig{Helper: "/builder-helper", Envd: "/envd", Source: "/recipe"},
		}
	})
	if f.app.localResources != nil || f.app.cfg.Nodes[0].Address == "" || f.app.templateBuilds == nil {
		t.Fatal("expected a controller with only remote execution and a local builder")
	}
	if got, err := os.ReadFile(filepath.Join(home, "cleanup.log")); err != nil || string(got) != "kill\nclean\nnet-down\n" {
		t.Fatalf("builder helper cleanup = %q, %v", got, err)
	}
	for _, dir := range []string{"vms", "snapshots"} {
		if _, err := os.Stat(filepath.Join(home, dir, "template-builder-orphan")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("orphan %s state: %v", dir, err)
		}
	}
}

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
