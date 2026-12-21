package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestRootColdBootWritableDrivesAndEntropy(t *testing.T) {
	c := networkConfig()
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	input, err := prepareNetwork(c, 1, firecracker.NetworkRequest{}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	slot := state{ID: "owned", Index: 1, Policy: &input.Policy, SpawnConfiguration: firecracker.SpawnConfiguration{
		VCPUs: 2, MemoryMiB: 96, VolumeSlots: 2,
	}}
	requests := make(map[string]any)
	err = executeFirstGuest(t.Context(), c, slot, "cold", inventory, func(_ context.Context, method, path string, body any) error {
		if method != "PUT" {
			t.Fatalf("unexpected request: %s %s", method, path)
		}
		if path == "/actions" && requests["/entropy"] == nil {
			t.Fatal("InstanceStart requested before entropy configuration")
		}
		requests[path] = body
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/drives/rootfs", "/drives/vol0", "/drives/vol1"} {
		drive, ok := requests[path].(map[string]any)
		if !ok || drive["is_read_only"] != false || drive["discard"] != true {
			t.Errorf("%s = %v; want writable drive with discard", path, requests[path])
		}
	}
	wantEntropy := map[string]any{
		"rate_limiter": map[string]any{
			"bandwidth": map[string]any{"size": 65536, "refill_time": 1000},
		},
	}
	if !reflect.DeepEqual(requests["/entropy"], wantEntropy) {
		t.Errorf("PUT /entropy = %v, want %v", requests["/entropy"], wantEntropy)
	}
	if !reflect.DeepEqual(requests["/actions"], map[string]any{"action_type": "InstanceStart"}) {
		t.Errorf("unexpected PUT /actions: %v", requests["/actions"])
	}
}

func TestRootFirstExecutionOptionalDevices(t *testing.T) {
	c := networkConfig()
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	input, err := prepareNetwork(c, 1, firecracker.NetworkRequest{}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	drives := []string{"/host/base", "/host/tools"}
	vsock := &firecracker.VsockConfig{GuestCID: 3, UDSPath: "/vsock/custom.sock", VsockID: "envd"}
	cold := []string{"/machine-config", "/boot-source", "/drives/rootfs", "/network-interfaces/eth0", "/entropy", "/drives/vol0"}
	for _, tc := range []struct {
		name   string
		load   bool
		drives []string
		vsock  *firecracker.VsockConfig
		want   []string
	}{
		{"legacy", false, nil, nil, append(cold, "/balloon", "/actions")},
		{"cold", false, drives, vsock, append(cold, "/drives/ro0", "/drives/ro1", "/balloon", "/vsock", "/actions")},
		{"load", true, drives, nil, []string{"/snapshot/load"}},
		{"load with vsock", true, drives, vsock, []string{"/snapshot/load"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			slot := state{ID: "owned", Index: 1, Policy: &input.Policy, Restore: tc.load}
			cfg := firecracker.SpawnConfiguration{ReadOnlyDrives: tc.drives, Vsock: tc.vsock}
			mode := "cold"
			if tc.load {
				mode, slot.SnapshotID = "load", "captured"
			} else {
				cfg.VCPUs, cfg.MemoryMiB, cfg.VolumeSlots = 1, 64, 1
				cfg.Balloon = &firecracker.BalloonConfig{DeflateOnOOM: true}
			}
			slot.SpawnConfiguration = cfg
			var paths []string
			err := executeFirstGuest(t.Context(), c, slot, mode, inventory, func(_ context.Context, method, path string, body any) error {
				if method != "PUT" {
					t.Fatalf("unexpected request: %s %s", method, path)
				}
				paths = append(paths, path)
				switch path {
				case "/drives/ro0", "/drives/ro1":
					id := path[len("/drives/"):]
					want := map[string]any{"drive_id": id, "path_on_host": "/shared/" + id, "is_root_device": false, "is_read_only": true}
					if !reflect.DeepEqual(body, want) {
						t.Errorf("%s = %v, want %v", path, body, want)
					}
				case "/vsock":
					raw, err := json.Marshal(body)
					if err != nil || string(raw) != `{"guest_cid":3,"uds_path":"/vsock/custom.sock","vsock_id":"envd"}` {
						t.Errorf("PUT /vsock = %s: %v", raw, err)
					}
				case "/snapshot/load":
					assertSnapshotLoad(t, body, "File", "/restore/snapshot.mem", true)
				}
				return nil
			})
			if err != nil || !reflect.DeepEqual(paths, tc.want) {
				t.Fatalf("requests = %v (%v), want %v", paths, err, tc.want)
			}
		})
	}
}

func assertSnapshotLoad(t *testing.T, body any, backend, path string, resume bool) {
	t.Helper()
	want := map[string]any{
		"snapshot_path":     "/restore/snapshot.state",
		"mem_backend":       map[string]string{"backend_type": backend, "backend_path": path},
		"track_dirty_pages": true,
		"resume_vm":         resume,
		"network_overrides": []map[string]string{{"iface_id": "eth0", "host_dev_name": "tap0"}},
	}
	if !reflect.DeepEqual(body, want) {
		t.Errorf("PUT /snapshot/load = %v, want %v", body, want)
	}
}

func TestRootRestoreReplacesVolumeImagesBeforeResume(t *testing.T) {
	c := networkConfig()
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	input, err := prepareNetwork(c, 1, firecracker.NetworkRequest{}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	slot := state{ID: "owned", Index: 1, Policy: &input.Policy, Restore: true}
	slot.recordSpawn(spawnSpec{Snapshot: "captured", Configuration: firecracker.SpawnConfiguration{
		VolumeSlots: 3, VolumePaths: []string{"/host/one", "/host/two"},
	}}, firecracker.RunIdentity{PID: 123})
	rejected := errors.New("drive rejected")
	for _, fail := range []bool{false, true} {
		want := []string{"PUT /snapshot/load", "PATCH /drives/vol0", "PATCH /drives/vol1"}
		if !fail {
			want = append(want, "PATCH /vm")
		}
		var requests []string
		err := executeFirstGuest(t.Context(), c, slot, "load", inventory, func(_ context.Context, method, path string, body any) error {
			requests = append(requests, method+" "+path)
			switch path {
			case "/snapshot/load":
				assertSnapshotLoad(t, body, "File", "/restore/snapshot.mem", false)
			case "/drives/vol0", "/drives/vol1":
				id := path[len("/drives/"):]
				expected := map[string]string{"drive_id": id, "path_on_host": "/attachments/" + id}
				if !reflect.DeepEqual(body, expected) {
					t.Errorf("%s: got %v, want %v", path, body, expected)
				}
				if fail && id == "vol1" {
					return rejected
				}
			case "/vm":
				if !reflect.DeepEqual(body, map[string]string{"state": "Resumed"}) {
					t.Errorf("unexpected resume body: %v", body)
				}
			}
			return nil
		})
		if (fail && !errors.Is(err, rejected)) || (!fail && err != nil) || !reflect.DeepEqual(requests, want) {
			t.Fatalf("fail=%t: got %v (%v), want %v", fail, requests, err, want)
		}
	}
}

func TestRootFirstExecutionRefusesCeilingNarrowedAfterSpawn(t *testing.T) {
	for _, tc := range []struct {
		name, mode, backend, path string
	}{
		{"cold", "cold", "", ""},
		{"file", "load", "File", "/restore/snapshot.mem"},
		{"uffd", "load", "Uffd", "/run/uffd.sock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode := tc.mode
			source := networkConfig()
			source.Egress.Mode = egress.Allowlist
			source.Egress.Rules = []egress.Rule{endpointRule("203.0.113.8", 443)}
			inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
			enabled := true
			input, err := prepareNetwork(source, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: &enabled}}, inventory)
			if err != nil {
				t.Fatal(err)
			}
			slot := state{ID: "owned", Index: 1, Policy: &input.Policy, Restore: mode == "load", SpawnConfiguration: firecracker.SpawnConfiguration{VCPUs: 2, MemoryMiB: 96, BootArgs: "console=ttyS0"}}
			wantPaths := []string{"/machine-config", "/boot-source", "/drives/rootfs", "/network-interfaces/eth0", "/entropy", "/actions"}
			if mode == "load" {
				slot.recordSpawn(spawnSpec{Snapshot: "root-recorded-capture", UFFD: tc.backend == "Uffd"}, firecracker.RunIdentity{PID: 123})
				wantPaths = []string{"/snapshot/load"}
			}
			target := source
			target.Egress = egress.Ceiling{Version: 1, Mode: egress.Deny}
			calls := 0
			api := func(context.Context, string, string, any) error { calls++; return nil }
			if err := executeFirstGuest(context.Background(), target, slot, mode, inventory, api); err == nil || calls != 0 {
				t.Fatalf("new execution escaped current-ceiling authorization: calls=%d err=%v", calls, err)
			}
			var paths []string
			api = func(_ context.Context, method, path string, body any) error {
				if method != "PUT" {
					t.Fatalf("unexpected legacy boot method: %s %s", method, path)
				}
				paths = append(paths, path)
				switch path {
				case "/machine-config":
					value, ok := body.(map[string]any)
					if !ok || value["vcpu_count"] != 2 || value["mem_size_mib"] != 96 || value["track_dirty_pages"] != true {
						t.Fatalf("cold machine configuration = %v; want 2 vCPUs, 96 MiB, and dirty page tracking", body)
					}
				case "/snapshot/load":
					assertSnapshotLoad(t, body, tc.backend, tc.path, true)
				}
				return nil
			}
			if err := executeFirstGuest(context.Background(), source, slot, mode, inventory, api); err != nil || !reflect.DeepEqual(paths, wantPaths) {
				t.Fatalf("first execution: got %v (%v), want %v", paths, err, wantPaths)
			}
			count := len(paths)
			if mode == "cold" {
				slot.UFFD = true
				if err := executeFirstGuest(t.Context(), source, slot, mode, inventory, api); err == nil || len(paths) != count {
					t.Fatal("cold boot accepted a UFFD custody record")
				}
				slot.UFFD = false
			}
			slot.ExecutionStarted = true
			if err := executeFirstGuest(context.Background(), source, slot, mode, inventory, api); err == nil || len(paths) != count {
				t.Fatal("root boot could repeat first execution")
			}
		})
	}
}
