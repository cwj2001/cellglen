package egress

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

func topology() Topology {
	return Topology{Guest4: netip.MustParseAddr("172.30.0.2"), Gateway4: netip.MustParseAddr("172.30.0.1"), HostAddresses: []netip.Addr{netip.MustParseAddr("10.200.0.2")}, SlotNetworks: []netip.Prefix{netip.MustParsePrefix("172.30.0.0/30"), netip.MustParsePrefix("10.200.0.0/16")}, Generation: 7, LogGroup: 42, DenyEventsPerSecond: 100}
}
func compiled(t *testing.T, c Ceiling, policy Captured, top Topology) RulesetPlan {
	t.Helper()
	p, err := Compile(c, policy, top)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNamespaceIRGoldenAndNetlinkEquivalence(t *testing.T) {
	c := ceiling(Deny)
	captured := resolved(t, c, Request{})
	top := topology()
	golden, err := os.ReadFile("testdata/deny.nft")
	if err != nil {
		t.Fatal(err)
	}
	// Hash the checked-in golden using the v1 receipt's original wire shape,
	// independently of the current RulesetPlan type and digest implementation.
	legacy := struct {
		CompilerVersion int
		PolicyDigest    string
		Digest          string
		NamespaceNFT    string
		Rules           []RuleIdentity
	}{1, captured.Digest, "", string(golden), []RuleIdentity{{0, "terminal-deny", "deny"}}}
	wire, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(wire)
	legacy.Digest = hex.EncodeToString(h[:])

	ir, err := CompileIR(c, captured, top)
	if err != nil {
		t.Fatal(err)
	}
	reconstructedIR, err := ReconstructIR(captured, top)
	if err != nil {
		t.Fatal(err)
	}
	reconstructedPlan, err := Reconstruct(captured, top)
	if err != nil {
		t.Fatal(err)
	}
	p := compiled(t, c, captured, top)
	for _, plan := range []RulesetPlan{p, reconstructedPlan, ir.ToRulesetPlan(), reconstructedIR.ToRulesetPlan()} {
		if plan.IR == nil || plan.IR.RenderNFT() != string(golden) || plan.NamespaceNFT != string(golden) {
			t.Fatalf("unexpected ruleset:\n%s", plan.NamespaceNFT)
		}
		if plan.PolicyDigest != captured.Digest || plan.Digest != legacy.Digest || plan.CompilerVersion != 1 || len(plan.Rules) != 1 || plan.Rules[0].Class != "deny" {
			t.Fatalf("invalid v1 plan identity: %+v", plan)
		}
		if !same(legacy, plan) {
			t.Fatal("IR changed the v1 JSON projection")
		}
	}
	again := compiled(t, c, captured, top)
	if !same(p, again) {
		t.Fatal("nondeterministic plan")
	}
}

func TestCompileAuthorizationBeforeDNATAndAudit(t *testing.T) {
	c := ceiling(Allowlist)
	c.Rules = []Rule{rule("203.0.113.0/24", TCP, PortRange{443, 443}), rule("203.0.113.0/24", UDP, PortRange{443, 444})}
	c.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	c.Infrastructure = []Rule{rule("10.0.0.9/32", TCP, PortRange{8443, 8443})}
	captured := resolved(t, c, Request{Internet: new(true), Infrastructure: c.Infrastructure})
	top := topology()
	top.PublishedTCP = []uint16{8080, 49983, 8080}
	p := compiled(t, c, captured, top)
	for _, required := range []string{
		"type filter hook prerouting priority -150; policy accept;",
		"type filter hook input priority 0; policy drop;",
		"type filter hook forward priority 0; policy drop;",
		"ct direction original ip daddr 10.0.0.9/32 meta l4proto tcp tcp dport { 8443 } ct mark set 0x00070001 counter name allowed_flows log prefix \"cg1:7:1\"",
		"ip daddr 192.0.2.53/32 meta l4proto udp udp dport { 53 }",
		"ip daddr 203.0.113.0/24 meta l4proto udp udp dport { 443-444 }",
		"ct direction original ct state new tcp dport 49983 ct mark set 0x0007ffff accept",
		"ct state related ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept",
	} {
		if !strings.Contains(p.NamespaceNFT, required) {
			t.Fatalf("missing rule: %s", required)
		}
	}
	for _, forbidden := range []string{"flush ruleset", "flags owner", "ct state established,related accept", "limit rate 100/second accept", "queue num", "dnat", "masquerade"} {
		if strings.Contains(p.NamespaceNFT, forbidden) {
			t.Fatalf("unsafe/unowned rule: %s", forbidden)
		}
	}
	if strings.Count(p.NamespaceNFT, "tcp dport 8080 ct mark set") != 1 {
		t.Fatal("published port duplication")
	}
	if len(p.Rules) != 6 || p.Rules[1].Class != "infrastructure" || p.Rules[2].Class != "dns" || p.Rules[4].Class != "workload" {
		t.Fatalf("class precedence: %+v", p.Rules)
	}
	// The conntrack mark fast path precedes all first-flow logging, including UDP
	// flows still in NEW state. Log failure does not supply a packet verdict.
	fast := strings.Index(p.NamespaceNFT, "ct direction original ct mark &")
	first := strings.Index(p.NamespaceNFT, "counter name allowed_flows log")
	if fast < 0 || first < fast {
		t.Fatal("UDP retransmission logging bypassed mark fast path")
	}
	if !strings.Contains(p.NamespaceNFT, "counter name denied_packets jump denied_log\n  drop") || !strings.Contains(p.NamespaceNFT, "queue-threshold 1 return\n  counter name audit_suppressed") {
		t.Fatal("log budget changed terminal deny")
	}
	// Permutation and duplicate publications cannot change a receipt's identity.
	slices.Reverse(top.PublishedTCP)
	other := compiled(t, c, captured, top)
	if p.Digest != other.Digest {
		t.Fatal("publication order changed plan")
	}
	top.Generation++
	other = compiled(t, c, captured, top)
	if p.Digest == other.Digest {
		t.Fatal("generation not bound")
	}
	if p.Rules[4].ID != other.Rules[4].ID {
		t.Fatal("semantic rule identity changed with generation")
	}
}

func TestPublishedTCPRangesAreCompactAndInboundOnly(t *testing.T) {
	c := ceiling(Deny)
	captured := resolved(t, c, Request{})
	top := topology()
	top.PreservePublished = true
	without := compiled(t, c, captured, top)
	top.PublishedTCP = []uint16{49983, 3000, 3000}
	top.PublishedTCPRanges = []PortRange{{65535, 65535}, {3001, 3010}, {2990, 3005}, {65534, 65535}}
	plan := compiled(t, c, captured, top)
	if !strings.Contains(plan.NamespaceNFT, `iifname "uplink" oifname "tap0" ip daddr 172.30.0.2 ct direction original ct state new tcp dport { 2990-3010, 49983, 65534-65535 } ct mark set 0x0007ffff accept`) {
		t.Fatalf("incorrect mixed publication: %s", plan.NamespaceNFT)
	}
	slices.Reverse(top.PublishedTCPRanges)
	again, err := Reconstruct(captured, top)
	if err != nil || again.Digest != plan.Digest {
		t.Fatalf("publication reconstruction changed: %v", err)
	}
	top.PublishedTCPRanges = []PortRange{{1, 65535}}
	all := compiled(t, c, captured, top)
	if strings.Count(all.NamespaceNFT, "ct state new tcp dport") != 1 || !strings.Contains(all.NamespaceNFT, "tcp dport 1-65535 ct mark set 0x0007ffff accept") {
		t.Fatal("any_app must use one range, including envd")
	}
	before, _, _ := strings.Cut(without.NamespaceNFT, " chain forward {")
	after, _, _ := strings.Cut(all.NamespaceNFT, " chain forward {")
	if before != after || !strings.Contains(after, "ct direction reply ct mark & 0x0000ffff == 0x0000ffff accept") {
		t.Fatal("publication changed guest-originated traffic classification")
	}
	for _, ranges := range [][]PortRange{{{0, 1}}, {{20, 19}}, slices.Repeat([]PortRange{{1, 65535}}, MaxRules+1)} {
		top.PublishedTCPRanges = ranges
		if _, err := Compile(c, captured, top); err == nil {
			t.Fatalf("accepted invalid publication %v", ranges)
		}
	}
}

func TestCompileRefusesMissingOrChangedTopology(t *testing.T) {
	c := ceiling(Allow)
	top := topology()
	top.HostAddresses = append(top.HostAddresses, netip.MustParseAddr("198.51.100.10"))
	top.ControlAddresses = []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	captured := resolved(t, c, Request{Internet: new(true)})
	if _, err := Compile(c, captured, top); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("missing topology protection must refuse, not narrow: %v", err)
	}
	ps, err := topologyProtection(top)
	if err != nil {
		t.Fatal(err)
	}
	c.Protected = ps
	captured = resolved(t, c, Request{Internet: new(true)})
	compiled(t, c, captured, top)
	if permits(captured.Effective, "198.51.100.10", TCP, 443) || permits(captured.Effective, "192.0.2.10", UDP, 443) {
		t.Fatal("globally routed host/control endpoint unprotected")
	}
	for _, change := range []func(*Topology){
		func(t *Topology) { t.HostAddresses = nil }, func(t *Topology) { t.SlotNetworks = nil }, func(t *Topology) { t.Guest4 = netip.Addr{} }, func(t *Topology) { t.Gateway4 = t.Guest4 },
		func(t *Topology) { t.SlotNetworks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} },
		func(t *Topology) { t.Generation = 0 }, func(t *Topology) { t.Generation = 65536 }, func(t *Topology) { t.LogGroup = 0 }, func(t *Topology) { t.DenyEventsPerSecond = 0 }, func(t *Topology) { t.DenyEventsPerSecond = 10001 },
		func(t *Topology) { t.PublishedTCP = []uint16{0} }, func(t *Topology) { t.HostAddresses = []netip.Addr{netip.MustParseAddr("fe80::1%eth0")} },
	} {
		next := top
		change(&next)
		if _, err := Compile(c, captured, next); err == nil {
			t.Fatal("invalid topology accepted")
		}
	}
	top.ControlAddresses = append(slices.Clone(top.ControlAddresses), netip.MustParseAddr("203.0.113.10"))
	if _, err := Compile(c, captured, top); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("topology change silently narrowed policy: %v", err)
	}
}

func TestCompileRoutedIPv6AndNarrowNeighborControl(t *testing.T) {
	c := ceiling(Allowlist)
	c.IPv6.Enabled = true
	c.Rules = []Rule{rule("2001:db8:2::/64", UDP, PortRange{443, 443})}
	top := topology()
	top.Guest6 = netip.MustParseAddr("2001:db8:1::2")
	top.Gateway6 = netip.MustParseAddr("fe80::1")
	top.UplinkHost6 = netip.MustParseAddr("2001:db8:ffff::2")
	top.UplinkPeer6 = netip.MustParseAddr("2001:db8:ffff::3")
	top.SlotNetworks = append(top.SlotNetworks, netip.MustParsePrefix("2001:db8:1::/64"))
	top.PublishedTCP = []uint16{49983}
	captured := resolved(t, c, Request{Internet: new(true)})
	p := compiled(t, c, captured, top)
	for _, required := range []string{
		"ip6 saddr 2001:db8:1::2 ip6 daddr { fe80::1, ff02::1:ff00:1 } ip6 hoplimit 255 icmpv6 type nd-neighbor-solicit icmpv6 code 0 @th,64,128 0xfe800000000000000000000000000001 accept",
		"ip6 saddr 2001:db8:1::2 ip6 daddr fe80::1 ip6 hoplimit 255 icmpv6 type nd-neighbor-advert icmpv6 code 0 @th,64,128 0x20010db8000100000000000000000002 accept",
		"ip6 daddr 2001:db8:2::/64 meta l4proto udp udp dport { 443 }",
		"ct state related meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept",
		"ip6 daddr 2001:db8:1::2 ct direction original ct state new tcp dport 49983",
	} {
		if !strings.Contains(p.NamespaceNFT, required) {
			t.Fatalf("missing IPv6 guard: %s", required)
		}
	}
	if strings.Count(p.NamespaceNFT, "iifname \"tap0\" jump neighbor") != 2 {
		t.Fatal("ND must pass both ingress and input")
	}
	if strings.Contains(p.NamespaceNFT, "router-advertisement") || strings.Contains(p.NamespaceNFT, "nat66") {
		t.Fatal("unrequested IPv6 routing mechanism")
	}
	top.Gateway6 = netip.Addr{}
	if _, err := Compile(c, captured, top); err == nil {
		t.Fatal("IPv6 without gateway accepted")
	}
}

func TestPublishedIPv6RemainsPrivateToHostIngress(t *testing.T) {
	c := ceiling(Deny)
	c.IPv6.Enabled = true
	top := topology()
	top.Guest6 = netip.MustParseAddr("2001:db8:1::2")
	top.Gateway6 = netip.MustParseAddr("2001:db8:1::1")
	top.UplinkHost6 = netip.MustParseAddr("2001:db8:ffff::2")
	top.UplinkPeer6 = netip.MustParseAddr("2001:db8:ffff::3")
	top.SlotNetworks = append(top.SlotNetworks, netip.MustParsePrefix("2001:db8:1::/64"))
	top.PublishedTCP = []uint16{49983}
	plan := compiled(t, c, resolved(t, c, Request{}), top)
	privateRule := "iifname \"uplink\" oifname \"tap0\" ip6 saddr 2001:db8:ffff::2 ip6 daddr 2001:db8:1::2 ct direction original ct state new tcp dport 49983"
	if !strings.Contains(plan.NamespaceNFT, privateRule) {
		t.Fatal("routed IPv6 opens the published guest service beyond the private host ingress")
	}
}

func TestCompilerRejectsExpectedConnectionsBeforeAuthorization(t *testing.T) {
	c := ceiling(Allow)
	captured := resolved(t, c, Request{Internet: new(true)})
	top := topology()
	top.PublishedTCP = []uint16{49983}
	plan := compiled(t, c, captured, top)
	_, prerouting, ok := strings.Cut(plan.NamespaceNFT, " chain prerouting {\n")
	if !ok {
		t.Fatal("missing prerouting chain")
	}
	guard := strings.Index(prerouting, "ct status expected jump denied")
	guest := strings.Index(prerouting, `iifname "tap0" jump guest`)
	if guard < 0 || guest < 0 || guard > guest {
		t.Fatal("helper-expected connections can inherit authorization marks before policy classification")
	}
}

func TestReconstructPreservesAppliedPlanWithoutNewAdmissionAuthority(t *testing.T) {
	c := ceiling(Allowlist)
	c.Rules = []Rule{rule("203.0.113.8/32", TCP, PortRange{443, 443})}
	captured := resolved(t, c, Request{Internet: new(true)})
	top := topology()
	applied := compiled(t, c, captured, top)
	// A changed protection inventory affects new admission, not the bytes of
	// an already applied plan whose native enforcement must still be verified.
	top.ControlAddresses = []netip.Addr{netip.MustParseAddr("203.0.113.8")}
	if _, err := Compile(c, captured, top); err == nil {
		t.Fatal("new application ignored changed topology protection")
	}
	recorded, err := Reconstruct(captured, top)
	if err != nil || !same(recorded, applied) {
		t.Fatalf("receipt reconstruction reinterpreted applied policy: %v", err)
	}
	captured.CeilingDigest = strings.Repeat("a", 64)
	if _, err := Reconstruct(captured, top); err == nil {
		t.Fatal("receipt reconstruction trusted a changed accepting ceiling digest")
	}
}
