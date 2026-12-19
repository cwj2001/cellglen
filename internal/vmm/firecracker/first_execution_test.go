package firecracker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDriverDelegatesFirstExecutionWithoutCallingGuestAPIActions(t *testing.T) {
	for _, restore := range []bool{false, true} {
		t.Run(map[bool]string{false: "cold", true: "load"}[restore], func(t *testing.T) {
			root := t.TempDir()
			bin := t.TempDir()
			log := filepath.Join(t.TempDir(), "commands")
			input := filepath.Join(t.TempDir(), "spawn-input")
			t.Setenv("HELPER_COMMAND_LOG", log)
			t.Setenv("HELPER_SPAWN_INPUT", input)
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
			for name, script := range map[string]string{
				"sudo":   "#!/bin/sh\nshift\nexec \"$@\"\n",
				"helper": "#!/bin/sh\nprintf '%s\\n' \"$*\" >>\"$HELPER_COMMAND_LOG\"\ncase \"$1\" in\nspawn) cat >\"$HELPER_SPAWN_INPUT\"; printf '%s' '{\"PID\":123,\"StartTicks\":456}';;\nboot) exit 0;;\n*) exit 1;;\nesac\n",
			} {
				if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
			}
			driver := &Driver{Root: root, Helper: filepath.Join(bin, "helper")}
			disk := filepath.Join(root, "vms", "owned", "rootfs.ext4")
			if err := os.MkdirAll(filepath.Dir(disk), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(disk, nil, 0600); err != nil {
				t.Fatal(err)
			}
			network := Network{Namespace: "cgvm-1", TapName: "tap0", GuestMAC: "02:00:00:00:00:01"}
			var err error
			if restore {
				snapshot := Snapshot{
					Mem: filepath.Join(root, "snapshots", "captured", "snapshot.mem"), State: filepath.Join(root, "snapshots", "captured", "snapshot.state"),
					VolumeSlots: 2, VolumePaths: []string{"/staged/data"},
				}
				_, err = driver.Restore(context.Background(), "owned", snapshot, disk, network, Placement{})
			} else {
				machine := Machine{VCPUs: 1, MemoryMiB: 64, VolumeSlots: 2, Balloon: &BalloonConfig{DeflateOnOOM: true, StatsPollingIntervalS: 2}}
				_, err = driver.Boot(context.Background(), "owned", machine, disk, network, Placement{}, "console=ttyS0")
			}
			if err != nil {
				t.Fatalf("driver attempted node-side first execution instead of root-owned boot: %v", err)
			}
			commands, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			mode := "cold"
			if restore {
				mode = "load"
			}
			if !strings.Contains(string(commands), "boot --id owned --slot 1 --mode "+mode) {
				t.Fatalf("root boot command missing: %s", commands)
			}
			raw, err := os.ReadFile(input)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := DecodeSpawnConfiguration(raw)
			if err != nil || cfg.VolumeSlots != 2 {
				t.Fatalf("typed spawn configuration = %+v: %v", cfg, err)
			}
			if restore && (len(cfg.VolumePaths) != 1 || cfg.VolumePaths[0] != "/staged/data" || cfg.Balloon != nil) {
				t.Fatalf("restore configuration = %+v", cfg)
			}
			if !restore && (len(cfg.VolumePaths) != 0 || cfg.Balloon == nil || !cfg.Balloon.DeflateOnOOM || cfg.Balloon.StatsPollingIntervalS != 2) {
				t.Fatalf("cold configuration = %+v", cfg)
			}
		})
	}
}
