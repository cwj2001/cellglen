package main

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/helperpolicy"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestCurrentBootPolicyUsesOnlyDaemonHeldGeneration(t *testing.T) {
	if os.Geteuid() != 0 && !privateTestNetNS(t) {
		return
	}
	previous := jailConfigPath
	t.Cleanup(func() { jailConfigPath = previous })
	jailConfigPath = filepath.Join(t.TempDir(), "policy.json")
	cfg := networkConfig()
	h := &authority{config: cfg, policyHeld: true}
	called := 0
	refused := errors.New("boot refused")
	boot := func(c firecracker.JailConfig) error {
		called++
		if c.NodeUID != cfg.NodeUID || c.MaxCaptureMiB != cfg.MaxCaptureMiB {
			t.Fatal("wrong policy generation")
		}
		return refused
	}
	if err := h.currentBootPolicy(boot); !errors.Is(err, refused) || called != 1 {
		t.Fatalf("daemon did not use its validated config: %v, calls=%d", err, called)
	}
	if _, err := os.Lstat(jailConfigPath + ".lock"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("daemon touched the policy lock: %v", err)
	}
	h.policyHeld = false
	write := func(c firecracker.JailConfig) {
		t.Helper()
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(jailConfigPath, raw, 0644); err != nil {
			t.Fatal(err)
		}
	}
	write(cfg)
	lock, err := helperpolicy.Lock(jailConfigPath, true)
	if err != nil {
		t.Fatal(err)
	}
	err = h.currentBootPolicy(boot)
	lock.Close()
	if err == nil || !strings.Contains(err.Error(), "busy") || called != 1 {
		t.Fatalf("standalone boot bypassed exclusive policy lock: %v, calls=%d", err, called)
	}
	if err := h.currentBootPolicy(boot); !errors.Is(err, refused) || called != 2 {
		t.Fatalf("unchanged standalone policy rejected: %v, calls=%d", err, called)
	}
	changed := cfg
	changed.MaxCaptureMiB++
	write(changed)
	if err := h.currentBootPolicy(boot); err == nil || !strings.Contains(err.Error(), "configuration changed") || called != 2 {
		t.Fatalf("standalone boot missed a changed configuration: %v, calls=%d", err, called)
	}
}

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
