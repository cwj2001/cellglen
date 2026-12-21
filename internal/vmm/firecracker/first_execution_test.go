package firecracker

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSpawnConfigurationOptionalDevices(t *testing.T) {
	const cold = `{"vcpus":1,"memoryMiB":64,`
	const vsock = `"vsock":{"guest_cid":3,"uds_path":"/vsock/custom.sock","vsock_id":"envd"}`
	for _, tc := range []struct {
		name, input string
		load, valid bool
	}{
		{"cold", cold + `"readOnlyDrives":["/a","/b"],` + vsock + `}`, false, true},
		{"load", `{"readOnlyDrives":["/a","/b"],"volumeSlots":1,"volumePaths":["/c"]}`, true, true},
		{"three drives", cold + `"readOnlyDrives":["/a","/b","/c"]}`, false, false},
		{"duplicate", `{"readOnlyDrives":["/a","/a"]}`, true, false},
		{"relative", cold + `"readOnlyDrives":["a"]}`, false, false},
		{"unclean", `{"readOnlyDrives":["/a/../b"]}`, true, false},
		{"root", cold + `"readOnlyDrives":["/"]}`, false, false},
		{"NUL", `{"readOnlyDrives":["/a\u0000b"]}`, true, false},
		{"overlap", `{"readOnlyDrives":["/a"],"volumeSlots":1,"volumePaths":["/a"]}`, true, false},
		{"unknown key", cold + `"vsock":{"guest_cid":3,"uds_path":"/vsock/s","other":1}}`, false, false},
		{"CID 2", cold + `"vsock":{"guest_cid":2,"uds_path":"/vsock/s"}}`, false, false},
		{"107 bytes", cold + `"vsock":{"guest_cid":3,"uds_path":"/vsock/` + strings.Repeat("x", 100) + `"}}`, false, true},
		{"108 bytes", cold + `"vsock":{"guest_cid":3,"uds_path":"/vsock/` + strings.Repeat("x", 101) + `"}}`, false, false},
		{"outside", cold + `"vsock":{"guest_cid":3,"uds_path":"/run/vsock.sock"}}`, false, false},
		{"subdirectory", cold + `"vsock":{"guest_cid":3,"uds_path":"/vsock/sub/s"}}`, false, false},
		{"vsock on load", `{` + vsock + `}`, true, true},
		{"load CID 2", `{"vsock":{"guest_cid":2,"uds_path":"/vsock/s"}}`, true, false},
		{"load 107 bytes", `{"vsock":{"guest_cid":3,"uds_path":"/vsock/` + strings.Repeat("x", 100) + `"}}`, true, true},
		{"load 108 bytes", `{"vsock":{"guest_cid":3,"uds_path":"/vsock/` + strings.Repeat("x", 101) + `"}}`, true, false},
		{"load outside", `{"vsock":{"guest_cid":3,"uds_path":"/run/vsock.sock"}}`, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := DecodeSpawnConfiguration([]byte(tc.input))
			if err == nil {
				err = cfg.Validate(tc.load, 128)
			}
			if (err == nil) != tc.valid {
				t.Fatalf("configuration %s: %v, want valid=%t", tc.input, err, tc.valid)
			}
		})
	}
	raw, err := json.Marshal(SpawnConfiguration{VCPUs: 1, MemoryMiB: 64})
	if err != nil || string(raw) != `{"vcpus":1,"memoryMiB":64}` {
		t.Fatalf("legacy spawn changed: %s (%v)", raw, err)
	}
}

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
			drives := []string{"/images/base", "/images/tools"}
			vsock := VsockConfig{GuestCID: 3, UDSPath: JailVsockSock}
			var err error
			if restore {
				snapshot := Snapshot{
					Mem: filepath.Join(root, "snapshots", "captured", "snapshot.mem"), State: filepath.Join(root, "snapshots", "captured", "snapshot.state"),
					VolumeSlots: 2, VolumePaths: []string{"/staged/data"}, ReadOnlyDrives: drives, Vsock: &vsock,
				}
				_, err = driver.Restore(context.Background(), "owned", snapshot, disk, network, Placement{})
			} else {
				machine := Machine{VCPUs: 1, MemoryMiB: 64, VolumeSlots: 2, Balloon: &BalloonConfig{DeflateOnOOM: true, StatsPollingIntervalS: 2}}
				machine.ReadOnlyDrives, machine.Vsock = drives, &vsock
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
			if err != nil || cfg.VolumeSlots != 2 || !slices.Equal(cfg.ReadOnlyDrives, drives) || cfg.Vsock == nil || *cfg.Vsock != vsock {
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
