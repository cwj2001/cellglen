package main

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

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
				if body.(map[string]any)["resume_vm"] != false {
					t.Error("snapshot resumed before disk replacement")
				}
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
			startPath := "/actions"
			if mode == "load" {
				slot.recordSpawn(spawnSpec{Snapshot: "root-recorded-capture", UFFD: tc.backend == "Uffd"}, firecracker.RunIdentity{PID: 123})
				startPath = "/snapshot/load"
			}
			target := source
			target.Egress = egress.Ceiling{Version: 1, Mode: egress.Deny}
			calls := 0
			api := func(context.Context, string, string, any) error { calls++; return nil }
			if err := executeFirstGuest(context.Background(), target, slot, mode, inventory, api); err == nil || calls != 0 {
				t.Fatalf("new execution escaped current-ceiling authorization: calls=%d err=%v", calls, err)
			}
			var paths []string
			configured, booted := false, false
			api = func(_ context.Context, method, path string, body any) error {
				if method != "PUT" {
					t.Fatalf("unexpected legacy boot method: %s %s", method, path)
				}
				paths = append(paths, path)
				if path == "/machine-config" {
					if mode != "cold" || configured || booted {
						t.Fatalf("unexpected machine configuration: paths=%v", paths)
					}
					value, ok := body.(map[string]any)
					if !ok || value["vcpu_count"] != 2 || value["mem_size_mib"] != 96 || value["track_dirty_pages"] != true {
						t.Fatalf("cold machine configuration = %v; want 2 vCPUs, 96 MiB, and dirty page tracking", body)
					}
					configured = true
				}
				if path == "/actions" || path == "/snapshot/load" {
					if path != startPath || booted || (mode == "cold" && !configured) {
						t.Fatalf("unexpected first execution request: paths=%v", paths)
					}
					booted = true
				}
				if path == "/snapshot/load" {
					value, ok := body.(map[string]any)
					if !ok || value["snapshot_path"] != "/restore/snapshot.state" || value["resume_vm"] != true || value["enable_diff_snapshots"] != true {
						t.Fatalf("snapshot load = %v; want captured jail state path, resume, and diff snapshots", body)
					}
					backend, ok := value["mem_backend"].(map[string]string)
					if !ok || backend["backend_type"] != tc.backend || backend["backend_path"] != tc.path {
						t.Fatalf("wrong RAM backend: %v", value["mem_backend"])
					}
				}
				return nil
			}
			if err := executeFirstGuest(context.Background(), source, slot, mode, inventory, api); err != nil || !booted {
				t.Fatalf("root did not perform first execution: paths=%v err=%v", paths, err)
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
