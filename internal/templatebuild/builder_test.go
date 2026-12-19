package templatebuild

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type buildVMInventory struct {
	entries []firecracker.ListEntry
	listErr error
	kill    func(string, int) error
}

func (d buildVMInventory) ListEntries(context.Context) ([]firecracker.ListEntry, error) {
	return d.entries, d.listErr
}

func (d buildVMInventory) KillSlot(_ context.Context, id string, slot int) error {
	return d.kill(id, slot)
}

func TestFirecrackerBuilderReapsOnlyUnleasedBuildSlots(t *testing.T) {
	home := t.TempDir()
	lease, err := firecracker.ReserveBuildSlot(home, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	entries := []firecracker.ListEntry{
		{ID: "template-builder-below", Slot: 2, Alive: true},
		{ID: "template-builder-orphan", Slot: 3, Alive: true},
		{ID: "template-builder-live", Slot: 4, Alive: true},
		{ID: "template-builder-not-a-builder", Slot: 5, Alive: true},
		{ID: "sandbox", Slot: 6, Alive: true},
		{ID: "template-builder-stopped", Slot: 7},
		{ID: "template-builder-above", Slot: 8, Alive: true},
	}
	for _, entry := range entries {
		if err := os.MkdirAll(filepath.Join(home, "snapshots", entry.ID), 0700); err != nil {
			t.Fatal(err)
		}
	}
	var killed []firecracker.ListEntry
	driver := buildVMInventory{entries: entries, kill: func(id string, slot int) error {
		if acquired, err := firecracker.TryNetworkSlot(lease, slot); err != nil || acquired {
			t.Fatalf("slot %d not held during kill: acquired=%v err=%v", slot, acquired, err)
		}
		killed = append(killed, firecracker.ListEntry{ID: id, Slot: slot})
		return nil
	}}
	cfg := FirecrackerBuildConfig{SlotMin: 3, SlotMax: 7}
	b, err := newFirecrackerBuilderInJail(cfg, firecracker.JailConfig{Home: home, Slots: 8}, driver)
	if err != nil {
		t.Fatal(err)
	}
	want := []firecracker.ListEntry{{ID: "template-builder-orphan", Slot: 3}, {ID: "template-builder-stopped", Slot: 7}}
	if !slices.Equal(killed, want) {
		t.Fatalf("reaped %v, want %v", killed, want)
	}
	for _, entry := range entries {
		_, err := os.Stat(filepath.Join(home, "snapshots", entry.ID))
		if entry.Slot == 3 || entry.Slot == 7 {
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("orphan capture %s: %v", entry.ID, err)
			}
			reused, err := firecracker.ReserveBuildSlot(home, entry.Slot)
			if err != nil {
				t.Fatal(err)
			}
			reused.Close()
		} else if err != nil {
			t.Fatalf("unrelated capture %s: %v", entry.ID, err)
		}
	}
	if len(b.slots) != 5 {
		t.Fatalf("available build slots after cleanup: %d", len(b.slots))
	}
}

func TestFirecrackerBuilderRecoveryFailureReturnsNoSlots(t *testing.T) {
	for _, stage := range []string{"list", "lease", "kill", "status", "net-down", "snapshot"} {
		t.Run(stage, func(t *testing.T) {
			home := t.TempDir()
			entry := firecracker.ListEntry{ID: "template-builder-orphan", Slot: 3, Alive: true}
			capture := filepath.Join(home, "snapshots", entry.ID)
			if stage == "snapshot" {
				if err := os.Symlink("snapshots", filepath.Dir(capture)); err != nil {
					t.Fatal(err)
				}
			} else if err := os.MkdirAll(capture, 0700); err != nil {
				t.Fatal(err)
			}
			if stage == "lease" {
				if err := os.Mkdir(filepath.Join(home, "networks.lock"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
			t.Setenv("PATH", home)
			t.Setenv("FAIL", stage)
			if err := os.WriteFile(filepath.Join(home, "sudo"), []byte(`#!/bin/sh
case "$3" in
status) if [ "$FAIL" = status ]; then echo '{"slot":4}'; else echo '{"slot":3}'; fi ;;
net-down) [ "$FAIL" != net-down ] ;;
*) exit 1 ;;
esac
`), 0700); err != nil {
				t.Fatal(err)
			}
			failure := errors.New("driver failed")
			driver := buildVMInventory{entries: []firecracker.ListEntry{entry}, kill: func(string, int) error {
				switch stage {
				case "list", "lease":
					t.Fatal("kill without inventory and exclusive lease")
				case "kill":
					return failure
				}
				return nil
			}}
			if stage == "list" {
				driver.listErr = failure
			}
			cfg := FirecrackerBuildConfig{Helper: "/helper", SlotMin: 2, SlotMax: 3}
			b, err := newFirecrackerBuilderInJail(cfg, firecracker.JailConfig{Home: home, Slots: 3}, driver)
			if b != nil || err == nil {
				t.Fatalf("startup returned builder=%v, err=%v", b, err)
			}
			if (stage == "list" || stage == "kill") && !errors.Is(err, failure) {
				t.Fatalf("lost driver error: %v", err)
			}
			if _, err := os.Stat(capture); stage != "snapshot" && err != nil {
				t.Fatalf("removed capture after %s failure: %v", stage, err)
			}
			if stage != "lease" {
				reused, err := firecracker.ReserveBuildSlot(home, entry.Slot)
				if err != nil {
					t.Fatal(err)
				}
				reused.Close()
			}
		})
	}
}

func TestFakeBuilderDeterministicArtifactsAndLaunchManifest(t *testing.T) {
	builder := FakeBuilder{
		FirecrackerSHA256: strings.Repeat("a", 64),
		KernelSHA256:      strings.Repeat("b", 64),
		EnvdSHA256:        strings.Repeat("c", 64),
	}
	req := BuildRequest{Spec: BuildSpec{
		TemplateID: "app", BaseImage: "alpine", CPUCount: 2, MemoryMB: 256, DiskSizeMB: 3,
		StartCmd: "exec ./serve", ReadyCmd: "./ready",
	}}
	var identity string
	for _, id := range []string{"first", "second"} {
		req.BuildID, req.OutDir = id, filepath.Join(t.TempDir(), "out")
		artifact, err := builder.Build(t.Context(), req, nil)
		if err != nil {
			t.Fatal(err)
		}
		manifest, err := fctemplate.Read(artifact.Dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := manifest.ValidateArtifacts(artifact.Dir); err != nil {
			t.Fatal(err)
		}
		if manifest.VCPUs != 2 || manifest.MemMiB != 256 || manifest.RootfsBytes != 3<<20 ||
			manifest.FirecrackerSHA256 != builder.FirecrackerSHA256 || manifest.KernelSHA256 != builder.KernelSHA256 || manifest.EnvdSHA256 != builder.EnvdSHA256 {
			t.Fatalf("built manifest = %+v", manifest)
		}
		got, err := manifest.Identity()
		if err != nil {
			t.Fatal(err)
		}
		if identity != "" && got != identity {
			t.Fatalf("identical build geometry produced different identities: %s and %s", identity, got)
		}
		identity = got
		data, err := os.ReadFile(filepath.Join(artifact.Dir, "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		var app imagespec.Manifest
		if err := json.Unmarshal(data, &app); err != nil {
			t.Fatal(err)
		}
		if app.Version != 2 || app.Launch == nil || app.Launch.Mode != imagespec.ApplicationMode ||
			!slices.Equal(app.Launch.Command, []string{"/bin/sh", "-c", "exec ./serve"}) ||
			app.Launch.Readiness == nil || app.Launch.Readiness.Kind != "command" ||
			!slices.Equal(app.Launch.Readiness.Command, []string{"/bin/sh", "-c", "./ready"}) {
			t.Fatalf("invalid application manifest: %+v", app.Launch)
		}
	}
}
