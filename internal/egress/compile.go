package egress

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// A full declaration, host inventory and control inventory have independent
// bounds. Allow two slot-local host addresses, the slot networks (including
// control CIDRs), both gateways and the two routed IPv6 uplink endpoints.
const (
	maxTopologyHosts      = MaxRules + 2
	maxProtectionPrefixes = MaxRules + maxTopologyHosts + MaxRules + MaxRules + 4
)

// SlotIsolation returns the slot networks and gateway addresses that workload
// traffic may never reach, including through a protected exception.
func (t Topology) SlotIsolation() []netip.Prefix {
	ps := make([]netip.Prefix, 0, len(t.SlotNetworks)+2)
	ps = append(ps, netip.PrefixFrom(t.Gateway4, 32))
	if t.Gateway6.IsValid() {
		ps = append(ps, netip.PrefixFrom(t.Gateway6, 128))
	}
	for _, p := range t.SlotNetworks {
		if normalized, err := prefix(p); err == nil {
			p = normalized
		}
		ps = append(ps, p)
	}
	return ps
}

// WithSlotIsolation binds a ceiling to the topology's non-overridable
// workload exclusions without changing the declaring ceiling's identity.
func (c Ceiling) WithSlotIsolation(t Topology) Ceiling {
	c.slotIsolation = t.SlotIsolation()
	return c
}

func topologyProtection(t Topology) ([]netip.Prefix, error) {
	if !t.Guest4.IsValid() || !t.Guest4.Is4() || t.Guest4.IsUnspecified() || !t.Guest4.IsGlobalUnicast() {
		return nil, fmt.Errorf("exact IPv4 guest required")
	}
	if !t.Gateway4.Is4() || t.Gateway4 == t.Guest4 || !t.Gateway4.IsGlobalUnicast() {
		return nil, fmt.Errorf("exact IPv4 gateway required")
	}
	if t.Guest6.IsValid() != t.Gateway6.IsValid() || (t.Gateway6.IsValid() && (!t.Gateway6.Is6() || t.Gateway6.Is4In6() || t.Gateway6.Zone() != "" || (!t.Gateway6.IsGlobalUnicast() && !t.Gateway6.IsLinkLocalUnicast()) || t.Gateway6 == t.Guest6)) {
		return nil, fmt.Errorf("exact IPv6 gateway required")
	}
	if t.Guest6.IsValid() && (!t.Guest6.Is6() || t.Guest6.Is4In6() || !t.Guest6.IsGlobalUnicast() || t.Guest6.Zone() != "") {
		return nil, fmt.Errorf("invalid routed IPv6 guest")
	}
	if t.Guest6.IsValid() != t.UplinkHost6.IsValid() || t.Guest6.IsValid() != t.UplinkPeer6.IsValid() {
		return nil, fmt.Errorf("routed IPv6 uplink required")
	}
	if t.Guest6.IsValid() {
		for _, a := range []netip.Addr{t.UplinkHost6, t.UplinkPeer6} {
			if !a.Is6() || a.Is4In6() || a.Zone() != "" || !a.IsGlobalUnicast() {
				return nil, fmt.Errorf("invalid routed IPv6 uplink")
			}
		}
		if t.UplinkHost6 == t.UplinkPeer6 || !netip.PrefixFrom(t.UplinkHost6, 127).Contains(t.UplinkPeer6) {
			return nil, fmt.Errorf("IPv6 uplink must be one distinct /127 pair")
		}
	}
	if len(t.HostAddresses) == 0 || len(t.SlotNetworks) == 0 {
		return nil, fmt.Errorf("topology inventory unavailable")
	}
	if len(t.HostAddresses) > maxTopologyHosts || len(t.SlotNetworks)+len(t.ControlNetworks) > MaxRules || len(t.ControlAddresses) > MaxRules || len(t.PublishedTCP) > MaxRules || len(t.PublishedTCPRanges) > MaxRules || len(t.CredentialBrokerPorts) > MaxCredentialBrokerPorts {
		return nil, ErrExpansion
	}
	if t.Generation == 0 || t.Generation > 65535 || t.LogGroup == 0 || t.DenyEventsPerSecond == 0 || t.DenyEventsPerSecond > 10000 {
		return nil, fmt.Errorf("invalid generation or audit budget")
	}
	var ps []netip.Prefix
	ps = append(ps, netip.PrefixFrom(t.Gateway4, 32))
	if t.Gateway6.IsValid() {
		ps = append(ps, netip.PrefixFrom(t.Gateway6, 128))
		ps = append(ps, netip.PrefixFrom(t.UplinkHost6, 128), netip.PrefixFrom(t.UplinkPeer6, 128))
	}
	for _, as := range [][]netip.Addr{t.HostAddresses, t.ControlAddresses} {
		for _, a := range as {
			a, err := address(a)
			if err != nil {
				return nil, err
			}
			ps = append(ps, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	contains4, contains6 := false, !t.Guest6.IsValid()
	for _, p := range t.SlotNetworks {
		p, err := prefix(p)
		if err != nil {
			return nil, err
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("catch-all slot network")
		}
		contains4 = contains4 || p.Contains(t.Guest4)
		contains6 = contains6 || p.Contains(t.Guest6)
		ps = append(ps, p)
	}
	if !contains4 || !contains6 {
		return nil, fmt.Errorf("guest missing from slot inventory")
	}
	for _, p := range t.ControlNetworks {
		p, err := prefix(p)
		if err != nil {
			return nil, err
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("catch-all control network")
		}
		ps = append(ps, p)
	}
	for _, p := range t.PublishedTCP {
		if p == 0 {
			return nil, fmt.Errorf("invalid published guest port")
		}
	}
	for _, p := range t.CredentialBrokerPorts {
		if p == 0 || p == 53 {
			return nil, fmt.Errorf("invalid credential broker port")
		}
	}
	return ps, nil
}

// ValidateTopologyCeiling preflights the same protection inventory and grant
// expansion as Compile, independently of a particular guest request.
func ValidateTopologyCeiling(ceiling Ceiling, t Topology) error {
	ps, err := topologyProtection(t)
	if err != nil {
		return err
	}
	ceiling.Protected = append(slices.Clip(ceiling.Protected), ps...)
	c, err := normalizeCeiling(ceiling.WithSlotIsolation(t), false)
	if err != nil {
		return err
	}
	_, err = permitted(c)
	return err
}

// Compile returns one complete, deterministic namespace filter transaction.
// It cannot run nft, enter a namespace, attach a reader, or establish custody.
// The helper must install before boot and require an independently attached
// collector; this text alone is not evidence of applied policy or audit delivery.
func Compile(ceiling Ceiling, captured Captured, t Topology) (RulesetPlan, error) {
	ps, err := topologyProtection(t)
	if err != nil {
		return RulesetPlan{}, err
	}
	if captured.IPv6 != t.Guest6.IsValid() {
		return RulesetPlan{}, fmt.Errorf("IPv6 policy requires matching routed topology")
	}
	// CheckRestore normalizes the combined inventory. Adding protection may
	// invalidate a capture, never silently narrow it.
	ceiling.Protected = append(slices.Clip(ceiling.Protected), ps...)
	if err = CheckRestore(ceiling.WithSlotIsolation(t), captured); err != nil {
		return RulesetPlan{}, err
	}
	return renderProjection(captured, t)
}

// Reconstruct derives the deterministic projection of an already applied,
// root-owned capture without consulting today's admission ceiling. It grants no
// installation authority: callers must verify the original receipt, namespace
// identity and observed native enforcement digest. New installs/restores use
// Compile with the current root ceiling instead.
func Reconstruct(captured Captured, t Topology) (RulesetPlan, error) {
	if _, err := topologyProtection(t); err != nil {
		return RulesetPlan{}, err
	}
	if captured.IPv6 != t.Guest6.IsValid() {
		return RulesetPlan{}, fmt.Errorf("IPv6 policy requires matching routed topology")
	}
	if err := ValidateCaptured(captured); err != nil {
		return RulesetPlan{}, err
	}
	isolation := t.SlotIsolation()
	if overlapsDestinations(captured.Effective, isolation) || overlapsDestinations(captured.DNS, isolation) {
		return RulesetPlan{}, ErrIncompatible
	}
	return renderProjection(captured, t)
}

// NormalizePublishedTCPRanges bounds declarations, not the number of covered
// ports. A node may supply both singleton application ports and intervals.
func NormalizePublishedTCPRanges(ranges []PortRange) ([]PortRange, error) {
	if len(ranges) > MaxRules {
		return nil, ErrExpansion
	}
	return ports(ranges)
}

func portExpression(ranges []PortRange) string {
	var b strings.Builder
	if len(ranges) > 1 {
		b.WriteString("{ ")
	}
	for i, p := range ranges {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprint(&b, p[0])
		if p[0] != p[1] {
			fmt.Fprintf(&b, "-%d", p[1])
		}
	}
	if len(ranges) > 1 {
		b.WriteString(" }")
	}
	return b.String()
}

func renderProjection(captured Captured, t Topology) (RulesetPlan, error) {
	workload, err := subtract(captured.Effective, captured.DNS)
	if err != nil {
		return RulesetPlan{}, err
	}
	domainSets, err := ProjectDomainSets(captured)
	if err != nil {
		return RulesetPlan{}, err
	}
	var publishedMatch string
	if len(t.PublishedTCPRanges) != 0 {
		combined := make([]PortRange, 0, len(t.PublishedTCPRanges)+len(t.PublishedTCP))
		combined = append(combined, t.PublishedTCPRanges...)
		for _, p := range t.PublishedTCP {
			combined = append(combined, PortRange{p, p})
		}
		merged, err := ports(combined)
		if err != nil {
			return RulesetPlan{}, err
		}
		publishedMatch = portExpression(merged)
	}
	var b strings.Builder
	fmt.Fprintln(&b, "add table inet cellglen_egress\nflush table inet cellglen_egress\ntable inet cellglen_egress {")
	fmt.Fprintln(&b, " counter denied_packets {}\n counter audit_suppressed {}\n counter allowed_flows {}")
	for _, ds := range domainSets {
		nftType := "ipv4_addr"
		if ds.Family == "ipv6" {
			nftType = "ipv6_addr"
		}
		fmt.Fprintf(&b, " set %s {\n  type %s\n  flags timeout\n  size %d\n }\n", ds.Name, nftType, ds.MaxSize)
	}
	if captured.IPv6 {
		neighborChain(&b, "neighbor", t.Guest6, t.Gateway6)
		neighborChain(&b, "uplink_neighbor", t.UplinkHost6, t.UplinkPeer6)
	}
	fmt.Fprintf(&b, " chain denied_log {\n  limit rate %d/second burst %d packets log prefix \"cg1:%d:0\" group %d snaplen 128 queue-threshold 1 return\n  counter name audit_suppressed\n }\n", t.DenyEventsPerSecond, t.DenyEventsPerSecond, t.Generation, t.LogGroup)
	fmt.Fprintln(&b, " chain denied {\n  counter name denied_packets jump denied_log\n  drop\n }")
	generation := t.Generation << 16
	fmt.Fprintln(&b, " chain guest {")
	fmt.Fprintln(&b, "  ct state { invalid, untracked } jump denied")
	fmt.Fprintf(&b, "  meta nfproto ipv4 ip saddr != %s jump denied\n", t.Guest4)
	if captured.IPv6 {
		fmt.Fprintf(&b, "  meta nfproto ipv6 ip6 saddr != %s jump denied\n", t.Guest6)
	} else {
		fmt.Fprintln(&b, "  meta nfproto ipv6 jump denied")
	}
	fmt.Fprintln(&b, "  meta nfproto ipv4 ip hdrlength != 5 jump denied\n  exthdr rt exists jump denied")
	fmt.Fprintln(&b, "  meta l4proto != { tcp, udp } jump denied\n  th sport 0 jump denied\n  th dport 0 jump denied")
	// Incoming published connections have a distinct mark. Only their reply
	// direction may use that mark at guest ingress; it is not an outbound grant.
	// On Generation 1 keep the exact mark literal for golden byte-stability; on
	// live net-update (Generation > 1) match any published mark (0xffff) so
	// active envd/SDK streams survive runtime policy reloads without interruption.
	if !t.PreservePublished {
		fmt.Fprintf(&b, "  ct direction reply ct mark 0x%08x accept\n", generation|65535)
	} else {
		fmt.Fprintln(&b, "  ct direction reply ct mark & 0x0000ffff == 0x0000ffff accept")
	}
	fmt.Fprintf(&b, "  ct direction original ct mark & 0xffff0000 == 0x%08x ct mark & 0x0000ffff != 0xffff accept\n", generation)
	var identities []RuleIdentity
	identities = append(identities, RuleIdentity{0, "terminal-deny", "deny"})
	number := 0
	dnsClass := captured.DNS
	if len(captured.Domains) > 0 || captured.HasBroker() {
		// Domain-bearing and credential-broker captures route guest DNS
		// exclusively to the fixed IPv4 slot gateway (DNAT'd to the node's
		// per-slot DNS proxy). Direct guest access to upstream resolvers on
		// port 53 is forbidden so guests cannot bypass domain/SNI filtering or
		// exfiltrate via direct DNS.
		gw4 := netip.PrefixFrom(t.Gateway4, 32)
		dnsClass = []Rule{
			{CIDR: gw4, Protocol: TCP, Ports: []PortRange{{53, 53}}},
			{CIDR: gw4, Protocol: UDP, Ports: []PortRange{{53, 53}}},
		}
	}
	var brokerClass []Rule
	if captured.HasBroker() {
		// Transparent credential-broker captures allow guest TCP traffic
		// strictly to the granted origin TLS ports on the fixed IPv4 slot
		// gateway (DNAT'd to the node's per-slot selective-SNI broker listener).
		// Non-broker captures emit zero broker rules and remain byte-identical
		// to existing goldens.
		gw4 := netip.PrefixFrom(t.Gateway4, 32)
		ports := slices.Clone(t.CredentialBrokerPorts)
		if len(ports) == 0 {
			ports = []uint16{443}
		}
		slices.Sort(ports)
		ports = slices.Compact(ports)
		portRanges := make([]PortRange, 0, len(ports))
		for _, p := range ports {
			portRanges = append(portRanges, PortRange{p, p})
		}
		brokerClass = []Rule{
			{CIDR: gw4, Protocol: TCP, Ports: portRanges},
		}
	}
	for _, class := range []struct {
		name  string
		rules []Rule
	}{{"infrastructure", captured.Infrastructure}, {"dns", dnsClass}, {"broker", brokerClass}, {"workload", workload}} {
		for _, r := range class.rules {
			number++
			id := digest(struct {
				Class string
				Rule  Rule
			}{class.name, r})
			identities = append(identities, RuleIdentity{number, id, class.name})
			family := "ip"
			if r.CIDR.Addr().Is6() {
				family = "ip6"
			}
			fmt.Fprintf(&b, "  ct direction original %s daddr %s meta l4proto %s %s dport { ", family, r.CIDR, r.Protocol, r.Protocol)
			for i, p := range r.Ports {
				if i > 0 {
					b.WriteString(", ")
				}
				if p[0] == p[1] {
					fmt.Fprint(&b, p[0])
				} else {
					fmt.Fprintf(&b, "%d-%d", p[0], p[1])
				}
			}
			fmt.Fprintf(&b, " } ct mark set 0x%08x counter name allowed_flows log prefix \"cg1:%d:%d\" group %d snaplen 128 queue-threshold 1 accept\n", generation|uint32(number), t.Generation, number, t.LogGroup)
		}
	}
	for _, ds := range domainSets {
		number++
		if number >= 65535 {
			return RulesetPlan{}, ErrExpansion
		}
		identities = append(identities, RuleIdentity{number, ds.RuleID, "workload"})
		family := "ip"
		if ds.Family == "ipv6" {
			family = "ip6"
		}
		fmt.Fprintf(&b, "  ct direction original %s daddr @%s meta l4proto %s %s dport { ", family, ds.Name, ds.Protocol, ds.Protocol)
		for i, p := range ds.Ports {
			if i > 0 {
				b.WriteString(", ")
			}
			if p[0] == p[1] {
				fmt.Fprint(&b, p[0])
			} else {
				fmt.Fprintf(&b, "%d-%d", p[0], p[1])
			}
		}
		fmt.Fprintf(&b, " } ct mark set 0x%08x counter name allowed_flows log prefix \"cg1:%d:%d\" group %d snaplen 128 queue-threshold 1 accept\n", generation|uint32(number), t.Generation, number, t.LogGroup)
	}
	fmt.Fprintln(&b, "  jump denied\n }")
	fmt.Fprintln(&b, " chain prerouting {\n  type filter hook prerouting priority -150; policy accept;")
	// Helper-created expectations may inherit their master's authorization mark.
	// Reject them before any interface-specific fast path or published-port rule.
	fmt.Fprintln(&b, "  ct status expected jump denied")
	if captured.IPv6 {
		fmt.Fprintln(&b, "  iifname \"tap0\" jump neighbor")
	}
	fmt.Fprintln(&b, "  iifname \"tap0\" jump guest\n }")
	fmt.Fprintln(&b, " chain input {\n  type filter hook input priority 0; policy drop;")
	if captured.IPv6 {
		fmt.Fprintln(&b, "  iifname \"tap0\" jump neighbor")
		fmt.Fprintln(&b, "  iifname \"uplink\" jump uplink_neighbor")
	}
	fmt.Fprintf(&b, "  iifname \"tap0\" ct direction original ct mark & 0xffff0000 == 0x%08x ct mark & 0x0000ffff != 0xffff accept\n", generation)
	fmt.Fprintln(&b, "  iifname \"tap0\" jump denied\n  iifname \"lo\" accept\n }")
	fmt.Fprintln(&b, " chain forward {\n  type filter hook forward priority 0; policy drop;\n  ct state { invalid, untracked } drop")
	fmt.Fprintf(&b, "  iifname \"tap0\" oifname \"uplink\" ct direction original ct mark & 0xffff0000 == 0x%08x ct mark & 0x0000ffff != 0xffff accept\n", generation)
	if !t.PreservePublished {
		fmt.Fprintf(&b, "  iifname \"tap0\" oifname \"uplink\" ct direction reply ct mark 0x%08x ct state established accept\n", generation|65535)
	} else {
		fmt.Fprintln(&b, "  iifname \"tap0\" oifname \"uplink\" ct direction reply ct mark & 0x0000ffff == 0x0000ffff ct state established accept")
	}
	fmt.Fprintf(&b, "  iifname \"uplink\" oifname \"tap0\" ct direction reply ct mark & 0xffff0000 == 0x%08x ct state established accept\n", generation)
	// Only ICMP errors associated by conntrack with an authorized flow are
	// accepted; generic related TCP/UDP flows and application helpers are not.
	fmt.Fprintf(&b, "  iifname \"uplink\" oifname \"tap0\" ct mark & 0xffff0000 == 0x%08x ct state related ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept\n", generation)
	if captured.IPv6 {
		fmt.Fprintf(&b, "  iifname \"uplink\" oifname \"tap0\" ct mark & 0xffff0000 == 0x%08x ct state related meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept\n", generation)
	}
	publish := func(match string) {
		fmt.Fprintf(&b, "  iifname \"uplink\" oifname \"tap0\" ip daddr %s ct direction original ct state new tcp dport %s ct mark set 0x%08x accept\n", t.Guest4, match, generation|65535)
		if captured.IPv6 {
			fmt.Fprintf(&b, "  iifname \"uplink\" oifname \"tap0\" ip6 saddr %s ip6 daddr %s ct direction original ct state new tcp dport %s ct mark set 0x%08x accept\n", t.UplinkHost6, t.Guest6, match, generation|65535)
		}
	}
	if publishedMatch != "" {
		publish(publishedMatch)
	} else {
		// Keep single-port-only projections byte-identical for existing receipts.
		published := slices.Clone(t.PublishedTCP)
		slices.Sort(published)
		for _, p := range slices.Compact(published) {
			publish(strconv.Itoa(int(p)))
		}
	}
	// Subsequent original-direction inbound packets retain the exact publication
	// mark, not a generic established exemption shared with outbound flows.
	if !t.PreservePublished {
		fmt.Fprintf(&b, "  iifname \"uplink\" oifname \"tap0\" ct direction original ct mark 0x%08x ct state established accept\n", generation|65535)
	} else {
		fmt.Fprintln(&b, "  iifname \"uplink\" oifname \"tap0\" ct direction original ct mark & 0x0000ffff == 0x0000ffff ct state established accept")
	}
	fmt.Fprintln(&b, "  iifname \"tap0\" jump denied\n }\n}")
	fmt.Fprintln(&b, "add table arp cellglen_egress\nflush table arp cellglen_egress\ntable arp cellglen_egress {\n chain input {\n  type filter hook input priority 0; policy drop;\n  iifname != \"tap0\" accept")
	fmt.Fprintf(&b, "  arp operation { request, reply } arp saddr ip %s arp daddr ip %s accept\n }\n}\n", t.Guest4, t.Gateway4)
	plan := RulesetPlan{CompilerVersion: CompilerVersion, PolicyDigest: captured.Digest, NamespaceNFT: b.String(), PublishedTCPMatch: publishedMatch, Rules: identities, DomainSets: domainSets}
	plan.Digest = digest(plan)
	return plan, nil
}

func neighborChain(b *strings.Builder, name string, source, gateway netip.Addr) {
	a := gateway.As16()
	multicast := [16]byte{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, a[13], a[14], a[15]}
	fmt.Fprintf(b, " chain %s {\n", name)
	fmt.Fprintf(b, "  ip6 saddr %s ip6 daddr { %s, %s } ip6 hoplimit 255 icmpv6 type nd-neighbor-solicit icmpv6 code 0 @th,64,128 0x%x accept\n", source, gateway, netip.AddrFrom16(multicast), gateway.As16())
	fmt.Fprintf(b, "  ip6 saddr %s ip6 daddr %s ip6 hoplimit 255 icmpv6 type nd-neighbor-advert icmpv6 code 0 @th,64,128 0x%x accept\n }\n", source, gateway, source.As16())
}
