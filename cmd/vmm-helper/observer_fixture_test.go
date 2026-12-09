package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// These are synthetic source-test records, never native custody evidence. Every
// checked-in byte comes through save(), including its real omitempty behavior.
func TestObserverSlotFixturesMatchHelperWriter(t *testing.T) {
	slotsPath := t.TempDir()
	slots, err := os.Open(slotsPath)
	if err != nil {
		t.Fatal(err)
	}
	defer slots.Close()
	previous := current
	current = &authority{slots: slots}
	defer func() { current = previous }()
	c := networkConfig()
	c.Egress.Mode = egress.Allowlist
	c.Egress.Rules = []egress.Rule{endpointRule("203.0.113.8", 443)}
	c.Egress.DNSServers = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	enabled := true
	plan, err := prepareNetwork(c, 3, firecracker.NetworkRequest{Request: egress.Request{Internet: &enabled}}, []netip.Addr{netip.MustParseAddr("192.0.2.10")})
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compileNetwork(c, 3, plan, []netip.Addr{netip.MustParseAddr("192.0.2.10")}, []uint16{49983})
	if err != nil {
		t.Fatal(err)
	}
	reserved := state{ID: "owned", Index: 3}
	applied := state{ID: "owned", Index: 3, Policy: &plan.Policy, PublishedTCP: []uint16{49983}, Receipt: firecracker.NetworkReceipt{Version: 1, Birth: "fixture-birth", BootID: "00000000-0000-0000-0000-000000000001", NamespaceDevice: 4, NamespaceInode: 123, PolicyDigest: plan.Policy.Digest, CompilerVersion: egress.CompilerVersion, PlanDigest: compiled.Digest, EnforcementDigest: strings.Repeat("a", 64), Generation: 1}}
	cold := applied
	cold.VMM = firecracker.RunIdentity{PID: 1234, StartTicks: 12345}
	cold.Proxy = firecracker.RunIdentity{PID: 1235, StartTicks: 12346}
	cold.Audit = firecracker.RunIdentity{PID: 1236, StartTicks: 12347}
	cold.HostStoragePorts = []uint16{49983}
	cold.SpawnConfiguration = firecracker.SpawnConfiguration{VCPUs: 1, MemoryMiB: 64, BootArgs: "fixture-private-init=must-not-emit"}
	cold.ExecutionStarted = true
	restored := cold
	restored.Restore = true
	restored.SnapshotID = "captured"
	restored.SpawnConfiguration = firecracker.SpawnConfiguration{}
	fixtureRoot := filepath.Join("..", "..", "validation", "fixtures", "helper-slots")
	for name, record := range map[string]state{"reserved": reserved, "applied": applied, "cold": cold, "restored": restored} {
		if err := save(record); err != nil {
			t.Fatal(err)
		}
		actual, err := os.ReadFile(filepath.Join(slotsPath, stateName(3)))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(fixtureRoot, name+".json")
		if os.Getenv("CELLGLEN_UPDATE_OBSERVER_FIXTURES") == "1" {
			if err := os.MkdirAll(fixtureRoot, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, actual, 0644); err != nil {
				t.Fatal(err)
			}
		}
		expected, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(actual, expected) {
			t.Fatalf("helper record schema changed; regenerate fixture %s with this writer test", name)
		}
	}
}

// Policy fixtures use the production JailConfig JSON encoder and are accepted
// by the real decoder; they are source-test inputs, not native evidence.
func TestObserverPolicyFixturesMatchConfigEncoder(t *testing.T) {
	withoutEgress := networkConfig()
	withoutEgress.Egress = egress.Ceiling{}
	ceiling := networkConfig()
	ceiling.Egress.Mode = egress.Allowlist
	ceiling.Egress.Rules = []egress.Rule{endpointRule("203.0.113.8", 443)}
	ceiling.Egress.DNSServers = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	ceiling.Egress.Protected = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	ceiling.Egress.ProtectedAllow = []egress.Rule{endpointRule("192.0.2.20", 443)}
	ceiling.Egress.Infrastructure = []egress.Rule{endpointRule("192.0.2.20", 49983)}
	routed := ceiling
	routed.Egress.IPv6.Enabled = true
	routed.NetworkIPv6 = &firecracker.RoutedIPv6{
		GuestPrefix:  netip.MustParsePrefix("2001:db8:100::/48"),
		UplinkPrefix: netip.MustParsePrefix("2001:db8:200::/112"),
	}
	routed.EgressAudit = &firecracker.EgressAuditConfig{Group: 42, DeniedEventsPerSecond: 100}
	fixtureRoot := filepath.Join("..", "..", "validation", "fixtures", "helper-policies")
	for name, config := range map[string]firecracker.JailConfig{
		"default": withoutEgress, "egress": ceiling, "routed": routed,
	} {
		actual, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := firecracker.DecodeJailConfig(actual); err != nil {
			t.Fatalf("invalid encoded policy %s: %v", name, err)
		}
		path := filepath.Join(fixtureRoot, name+".json")
		if os.Getenv("CELLGLEN_UPDATE_OBSERVER_FIXTURES") == "1" {
			if err := os.MkdirAll(fixtureRoot, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, actual, 0644); err != nil {
				t.Fatal(err)
			}
		}
		expected, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(actual, expected) {
			t.Fatalf("helper policy schema changed; regenerate fixture %s with this encoder test", name)
		}
	}
}
