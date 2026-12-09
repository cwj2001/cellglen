package main

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestRootFirstExecutionRefusesCeilingNarrowedAfterSpawn(t *testing.T) {
	for _, mode := range []string{"cold", "load"} {
		t.Run(mode, func(t *testing.T) {
			source := networkConfig()
			source.Egress.Mode = egress.Allowlist
			source.Egress.Rules = []egress.Rule{endpointRule("203.0.113.8", 443)}
			inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
			enabled := true
			input, err := prepareNetwork(source, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: &enabled}}, inventory)
			if err != nil {
				t.Fatal(err)
			}
			slot := state{ID: "owned", Index: 1, Policy: &input.Policy, Restore: mode == "load", SpawnConfiguration: firecracker.SpawnConfiguration{VCPUs: 1, MemoryMiB: 64, BootArgs: "console=ttyS0"}}
			if mode == "load" {
				slot.SnapshotID = "root-recorded-capture"
				slot.SpawnConfiguration = firecracker.SpawnConfiguration{}
			}
			target := source
			target.Egress = egress.Ceiling{Version: 1, Mode: egress.Deny}
			calls := 0
			api := func(context.Context, string, any) error { calls++; return nil }
			if err := executeFirstGuest(context.Background(), target, slot, mode, inventory, api); err == nil || calls != 0 {
				t.Fatalf("new execution escaped current-ceiling authorization: calls=%d err=%v", calls, err)
			}
			paths := []string{}
			booted := false
			api = func(_ context.Context, path string, body any) error {
				paths = append(paths, path)
				if path == "/actions" || path == "/snapshot/load" {
					if booted {
						return errors.New("duplicate execution")
					}
					booted = true
				}
				if path == "/snapshot/load" {
					value := body.(map[string]any)
					if value["snapshot_path"] != "/restore/snapshot.state" || !value["resume_vm"].(bool) {
						t.Fatal("load did not use fixed captured jail paths")
					}
				}
				return nil
			}
			if err := executeFirstGuest(context.Background(), source, slot, mode, inventory, api); err != nil || !booted {
				t.Fatalf("root did not perform first execution: paths=%v err=%v", paths, err)
			}
			slot.ExecutionStarted = true
			count := len(paths)
			if err := executeFirstGuest(context.Background(), source, slot, mode, inventory, api); err == nil || len(paths) != count {
				t.Fatal("root boot could repeat first execution")
			}
			if strings.Join(paths, ",") == "" {
				t.Fatal("no root API action was made")
			}
		})
	}
}
