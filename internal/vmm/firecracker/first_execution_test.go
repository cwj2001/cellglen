package firecracker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/qos"
)

func TestSpawnConfigurationOptionalDevices(t *testing.T) {
	const cold = `{"vcpus":1,"memoryMiB":64,`
	const vsock = `"vsock":{"guest_cid":3,"uds_path":"/vsock/custom.sock","vsock_id":"envd"}`
	for _, tc := range []struct {
		name, input string
		load, valid bool
	}{
		{"cold", cold + `"readOnlyDrives":["/a","/b"],` + vsock + `}`, false, true},
		{"cold with volume", cold + `"volumeSlots":2,"volumePaths":["/a"]}`, false, true},
		{"cold with extra volume", cold + `"volumeSlots":1,"volumePaths":["/a","/b"]}`, false, false},
		{"load", `{"readOnlyDrives":["/a","/b"],"volumeSlots":1,"volumePaths":["/c"]}`, true, true},
		{"fast device", `{"driveRateLimit":{"opsPerSec":20,"fastRefillOps":true}}`, true, true},
		{"no corresponding rate", `{"driveRateLimit":{"opsPerSec":20,"fastRefillBytes":true}}`, true, false},
		{"invalid ops rate", `{"networkRateLimit":{"tx":{"opsPerSec":9}}}`, true, false},
		{"invalid burst", `{"driveRateLimit":{"opsPerSec":20,"burstBytes":1}}`, true, false},
		{"duplicate rate", `{"driveRateLimit":{"opsPerSec":20,"opsPerSec":21}}`, true, false},
		{"null direction", `{"networkRateLimit":{"rx":null}}`, true, false},
		{"unknown field", `{"networkRateLimit":{"rx":{"opsPerSec":20,"fast":true}}}`, true, false},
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

func TestSpawnConfigurationRequestedConnLimitStrict(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		want        *egress.ConnLimit
	}{
		{"omitted", `{}`, nil},
		{"rate", `{"requestedConnLimit":{"newConnsPerSecond":7}}`, &egress.ConnLimit{NewConnsPerSecond: 7}},
		{"null", `{"requestedConnLimit":null}`, nil},
		{"duplicate", `{"requestedConnLimit":{"newConnsPerSecond":7},"requestedConnLimit":{"newConnsPerSecond":8}}`, nil},
		{"unknown nested field", `{"requestedConnLimit":{"newConnsPerSecond":7,"other":1}}`, nil},
		{"nested alias", `{"requestedConnLimit":{"NewConnsPerSecond":7}}`, nil},
		{"nested duplicate", `{"requestedConnLimit":{"newConnsPerSecond":7,"newConnsPerSecond":8}}`, nil},
		{"nested null", `{"requestedConnLimit":{"maxConcurrentConns":32,"newConnsPerSecond":null}}`, nil},
		{"wrong type", `{"requestedConnLimit":{"newConnsPerSecond":"7"}}`, nil},
		{"empty", `{"requestedConnLimit":{}}`, nil},
		{"out of range", `{"requestedConnLimit":{"maxConcurrentConns":15}}`, nil},
		{"burst without rate", `{"requestedConnLimit":{"newConnsBurst":7}}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodeSpawnConfiguration([]byte(tc.input))
			valid := tc.input == `{}` || tc.want != nil
			if (err == nil) != valid || valid && !reflect.DeepEqual(got.RequestedConnLimit, tc.want) {
				t.Fatalf("decode %s: got %+v, %v; want %+v (valid=%t)", tc.input, got.RequestedConnLimit, err, tc.want, valid)
			}
		})
	}
}

func TestSharedFSVsockPlacementIndependentOfSlot(t *testing.T) {
	const home = "/state"
	socket, err := HostSharedFSUDSPath(home, "vm")
	if err != nil {
		t.Fatal(err)
	}
	cfg := SpawnConfiguration{SharedFSSock: socket, Vsock: &VsockConfig{GuestCID: VsockMinGuestCID, UDSPath: JailVsockSock}}
	for _, airGapped := range []bool{false, true} {
		for _, slot := range []int{1, 7, 32767} {
			if err := cfg.ValidateVsockPlacement(home, "vm", slot, airGapped); err != nil {
				t.Fatalf("CID 3 on slot %d (air-gapped=%t): %v", slot, airGapped, err)
			}
		}
		if err := cfg.ValidateVsockPlacement(home, "other", 7, airGapped); err == nil {
			t.Fatal("accepted another VM's shared directory socket")
		}
		cfg.Vsock.GuestCID = 9
		if err := cfg.ValidateVsockPlacement(home, "vm", 7, airGapped); err == nil {
			t.Fatal("accepted a slot-derived shared directory CID")
		}
		cfg.Vsock.GuestCID = VsockMinGuestCID
	}
}

func TestDriverPassesExplicitAirGappedSlotForColdAndFileRestore(t *testing.T) {
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	for _, mode := range []string{"cold", "load"} {
		t.Run(mode, func(t *testing.T) {
			d, snapshot, disk, _ := uffdRestoreFixture(t)
			snapshot.Mem = filepath.Join(filepath.Dir(snapshot.State), "snapshot.mem")
			vsock := VsockConfig{GuestCID: 3, UDSPath: "/vsock/vsock.sock"}
			paths := []string{"/staging/volume.ext4"}
			machine := Machine{VCPUs: 1, MemoryMiB: 64, Vsock: &vsock, VolumeSlots: 2, VolumePaths: paths}
			snapshot.Vsock, snapshot.VolumeSlots, snapshot.VolumePaths = &vsock, 2, paths
			daemon, calls := startMockHelperDaemon(t, func(req HelperRPCRequest, input []byte) mockRPCResult {
				want := []string{"--id", "vm", "--slot", "9"}
				switch req.Verb {
				case "spawn":
					want = append(want, "--no-nic")
					if mode == "load" {
						want = append(want, "--snapshot", "snap")
					}
					cfg, err := DecodeSpawnConfiguration(input)
					if !slices.Equal(req.Args, want) || err != nil || cfg.Vsock == nil || *cfg.Vsock != vsock || cfg.VolumeSlots != 2 || !slices.Equal(cfg.VolumePaths, paths) {
						t.Errorf("unexpected spawn authority: %v, %+v: %v", req.Args, cfg, err)
					}
					return mockRPCResult{resp: HelperRPCResponse{OK: true}, output: []byte(`{"PID":123,"StartTicks":456}`)}
				case "boot":
					want = append(want, "--mode", mode)
					if !slices.Equal(req.Args, want) || len(input) != 0 {
						t.Errorf("unexpected boot authority: %v %q", req.Args, input)
					}
					return mockRPCResult{resp: HelperRPCResponse{OK: true}}
				default:
					t.Errorf("unexpected helper operation %q", req.Verb)
					return mockRPCResult{}
				}
			})
			t.Setenv(HelperDaemonSocketEnv, daemon)
			var run RunIdentity
			var err error
			if mode == "cold" {
				_, err = d.Boot(t.Context(), "vm", machine, disk, Network{}, Placement{}, "")
				if err == nil || calls.Load() != 0 {
					t.Fatalf("implicit air-gapped slot dispatched: %v", err)
				}
				run, err = d.Boot(t.Context(), "vm", machine, disk, Network{Slot: 9}, Placement{}, "")
			} else {
				run, err = d.Restore(t.Context(), "vm", snapshot, disk, Network{Slot: 9}, Placement{})
			}
			if err != nil || calls.Load() != 2 || run != (RunIdentity{PID: 123, StartTicks: 456}) {
				t.Fatalf("air-gapped %s: run=%+v calls=%d err=%v", mode, run, calls.Load(), err)
			}
		})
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
			limits := qos.WorkloadQoS{
				DriveRateLimit:   &TokenBucketLimit{OpsPerSec: 20, FastRefillOps: true},
				NetworkRateLimit: &NetworkRateLimitConfig{TX: &TokenBucketLimit{BytesPerSec: 1 << 20, FastRefillBytes: true}},
				NetworkConnLimit: &egress.ConnLimit{NewConnsPerSecond: 7},
			}
			ctx := WithEffectiveQoS(t.Context(), limits)
			var err error
			if restore {
				snapshot := Snapshot{
					Mem: filepath.Join(root, "snapshots", "captured", "snapshot.mem"), State: filepath.Join(root, "snapshots", "captured", "snapshot.state"),
					VolumeSlots: 2, VolumePaths: []string{"/staged/data"}, ReadOnlyDrives: drives, Vsock: &vsock,
				}
				_, err = driver.Restore(ctx, "owned", snapshot, disk, network, Placement{})
			} else {
				machine := Machine{VCPUs: 1, MemoryMiB: 64, VolumeSlots: 2, Balloon: &BalloonConfig{DeflateOnOOM: true, StatsPollingIntervalS: 2}}
				machine.ReadOnlyDrives, machine.Vsock = drives, &vsock
				_, err = driver.Boot(ctx, "owned", machine, disk, network, Placement{}, "console=ttyS0")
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
			if !reflect.DeepEqual(cfg.DriveRateLimit, limits.DriveRateLimit) || !reflect.DeepEqual(cfg.NetworkRateLimit, limits.NetworkRateLimit) {
				t.Fatalf("spawn dropped resolved rate or refill constraints: %s", raw)
			}
			if cfg.RequestedConnLimit != nil {
				t.Fatalf("regular spawn carried a rewind-only connection request: %s", raw)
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
