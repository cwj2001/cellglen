package main

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestSpawnReauthorizesNetUpPlanAgainstCurrentCeiling(t *testing.T) {
	for _, restore := range []bool{false, true} {
		t.Run(map[bool]string{false: "fresh", true: "restore"}[restore], func(t *testing.T) {
			source := networkConfig()
			source.Egress.Mode = egress.Allowlist
			source.Egress.Rules = []egress.Rule{endpointRule("203.0.113.8", 443)}
			inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
			enabled := true
			input, err := prepareNetwork(source, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: &enabled}}, inventory)
			if err != nil {
				t.Fatal(err)
			}
			input.Restore = restore
			applied, err := compileNetwork(source, 1, input, inventory, []uint16{49983})
			if err != nil {
				t.Fatal(err)
			}
			slot := state{ID: "preboot", Index: 1, Policy: &input.Policy, Restore: restore, PublishedTCP: []uint16{49983}, Receipt: firecracker.NetworkReceipt{
				Version: 1, Birth: "preboot-birth", BootID: "00000000-0000-0000-0000-000000000001", NamespaceInode: 1, PolicyDigest: input.Policy.Digest,
				CompilerVersion: egress.CompilerVersion, PlanDigest: applied.Digest, EnforcementDigest: strings.Repeat("a", 64), Generation: 1}}
			if err := authorizeSlotBoot(source, slot, inventory); err != nil {
				t.Fatalf("unchanged-ceiling boot refused: %v", err)
			}
			target := source
			target.Egress = egress.Ceiling{Version: 1, Mode: egress.Deny}
			if _, err := recordedNetworkPlan(target, slot, inventory); err != nil {
				t.Fatalf("existing-slot observation should survive ceiling change: %v", err)
			}
			if err := authorizeSlotBoot(target, slot, inventory); err == nil {
				t.Fatal("spawn would boot a new guest after incompatible ceiling replacement")
			}
		})
	}
}
