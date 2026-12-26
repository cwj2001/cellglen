package egress

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// NamespaceIR is the canonical, side-effect-free projection of the namespace's
// inet and arp cellglen_egress tables. Callers must treat it as immutable.
type NamespaceIR struct {
	CompilerVersion int
	PolicyDigest    string
	IPv6            bool
	Counters        [3]string // denied_packets, audit_suppressed, allowed_flows
	DomainSets      []DomainSetSpec
	Neighbor        *NeighborChainIR
	UplinkNeighbor  *NeighborChainIR
	Denied          DeniedAuditIR
	Guest           GuestChainIR
	Forward         ForwardChainIR
	ARP             ARPChainIR
}

type NeighborChainIR struct {
	Name      string
	Source    netip.Addr
	Gateway   netip.Addr
	Multicast netip.Addr
}

type DeniedAuditIR struct {
	RatePerSecond uint32
	Burst         uint32
	Generation    uint32
	LogGroup      uint16
}

type AllowRuleIR struct {
	Number    uint32
	ID        string
	Class     string // infrastructure, dns, broker, or workload
	IPv6      bool
	CIDR      netip.Prefix // Valid iff DomainSet is empty.
	DomainSet string
	Protocol  Protocol
	Ports     []PortRange
	Mark      uint32
	LogPrefix string
	LogGroup  uint16
}

type GuestChainIR struct {
	Guest4            netip.Addr
	Guest6            netip.Addr
	Generation        uint32
	GenerationMark    uint32 // Generation << 16
	PreservePublished bool
	AllowRules        []AllowRuleIR
}

type ForwardChainIR struct {
	Guest4             netip.Addr
	Guest6             netip.Addr
	UplinkHost6        netip.Addr
	GenerationMark     uint32
	PreservePublished  bool
	PublishedRanges    []PortRange // Merged with singleton declarations when ranges are configured.
	PublishedSingleTCP []uint16    // Sorted and compacted when no ranges are configured.
}

type ARPChainIR struct {
	Guest4   netip.Addr
	Gateway4 netip.Addr
}

// ToRulesetPlan preserves the version 1 receipt's text and JSON projection.
// The plan and the IR share read-only domain set specifications.
func (ir *NamespaceIR) ToRulesetPlan() RulesetPlan {
	identities := make([]RuleIdentity, 1, 1+len(ir.Guest.AllowRules))
	identities[0] = RuleIdentity{0, "terminal-deny", "deny"}
	for _, r := range ir.Guest.AllowRules {
		identities = append(identities, RuleIdentity{int(r.Number), r.ID, r.Class})
	}
	match := ir.publishedMatch()
	plan := RulesetPlan{
		CompilerVersion: ir.CompilerVersion, PolicyDigest: ir.PolicyDigest,
		NamespaceNFT: ir.renderNFT(match), PublishedTCPMatch: match,
		Rules: identities, DomainSets: ir.DomainSets, IR: ir,
	}
	plan.Digest = digest(plan)
	return plan
}

func writePorts(b *strings.Builder, ports []PortRange) {
	for i, p := range ports {
		if i > 0 {
			b.WriteString(", ")
		}
		if p[0] == p[1] {
			fmt.Fprint(b, p[0])
		} else {
			fmt.Fprintf(b, "%d-%d", p[0], p[1])
		}
	}
}

func (ir *NamespaceIR) publishedMatch() string {
	ports := ir.Forward.PublishedRanges
	if len(ports) == 0 {
		return ""
	}
	var b strings.Builder
	if len(ports) > 1 {
		b.WriteString("{ ")
	}
	writePorts(&b, ports)
	if len(ports) > 1 {
		b.WriteString(" }")
	}
	return b.String()
}

// RenderNFT renders the byte-stable version 1 nft transaction.
func (ir *NamespaceIR) RenderNFT() string {
	return ir.renderNFT(ir.publishedMatch())
}

func (ir *NamespaceIR) renderNFT(publishedMatch string) string {
	var b strings.Builder
	fmt.Fprintln(&b, "add table inet cellglen_egress\nflush table inet cellglen_egress\ntable inet cellglen_egress {")
	for _, name := range ir.Counters {
		fmt.Fprintf(&b, " counter %s {}\n", name)
	}
	for _, ds := range ir.DomainSets {
		nftType := "ipv4_addr"
		if ds.Family == "ipv6" {
			nftType = "ipv6_addr"
		}
		fmt.Fprintf(&b, " set %s {\n  type %s\n  flags timeout\n  size %d\n }\n", ds.Name, nftType, ds.MaxSize)
	}
	if ir.IPv6 {
		ir.Neighbor.renderNFT(&b)
		ir.UplinkNeighbor.renderNFT(&b)
	}
	d := ir.Denied
	fmt.Fprintf(&b, " chain denied_log {\n  limit rate %d/second burst %d packets log prefix \"cg1:%d:0\" group %d snaplen 128 queue-threshold 1 return\n  counter name %s\n }\n", d.RatePerSecond, d.Burst, d.Generation, d.LogGroup, ir.Counters[1])
	fmt.Fprintf(&b, " chain denied {\n  counter name %s jump denied_log\n  drop\n }\n", ir.Counters[0])
	ir.Guest.renderNFT(&b, ir.IPv6, ir.Counters[2])
	fmt.Fprintln(&b, " chain prerouting {\n  type filter hook prerouting priority -150; policy accept;")
	// Reject expectations that might inherit their master's authorization mark.
	fmt.Fprintln(&b, "  ct status expected jump denied")
	if ir.IPv6 {
		fmt.Fprintf(&b, "  iifname \"tap0\" jump %s\n", ir.Neighbor.Name)
	}
	fmt.Fprintln(&b, "  iifname \"tap0\" jump guest\n }")
	fmt.Fprintln(&b, " chain input {\n  type filter hook input priority 0; policy drop;")
	if ir.IPv6 {
		fmt.Fprintf(&b, "  iifname \"tap0\" jump %s\n", ir.Neighbor.Name)
		fmt.Fprintf(&b, "  iifname \"uplink\" jump %s\n", ir.UplinkNeighbor.Name)
	}
	fmt.Fprintf(&b, "  iifname \"tap0\" ct direction original ct mark & 0xffff0000 == 0x%08x ct mark & 0x0000ffff != 0xffff accept\n", ir.Guest.GenerationMark)
	fmt.Fprintln(&b, "  iifname \"tap0\" jump denied\n  iifname \"lo\" accept\n }")
	ir.Forward.renderNFT(&b, ir.IPv6, publishedMatch)
	fmt.Fprintln(&b, "add table arp cellglen_egress\nflush table arp cellglen_egress\ntable arp cellglen_egress {\n chain input {\n  type filter hook input priority 0; policy drop;\n  iifname != \"tap0\" accept")
	fmt.Fprintf(&b, "  arp operation { request, reply } arp saddr ip %s arp daddr ip %s accept\n }\n}\n", ir.ARP.Guest4, ir.ARP.Gateway4)
	return b.String()
}

func (n *NeighborChainIR) renderNFT(b *strings.Builder) {
	fmt.Fprintf(b, " chain %s {\n", n.Name)
	fmt.Fprintf(b, "  ip6 saddr %s ip6 daddr { %s, %s } ip6 hoplimit 255 icmpv6 type nd-neighbor-solicit icmpv6 code 0 @th,64,128 0x%x accept\n", n.Source, n.Gateway, n.Multicast, n.Gateway.As16())
	fmt.Fprintf(b, "  ip6 saddr %s ip6 daddr %s ip6 hoplimit 255 icmpv6 type nd-neighbor-advert icmpv6 code 0 @th,64,128 0x%x accept\n }\n", n.Source, n.Gateway, n.Source.As16())
}

func (g *GuestChainIR) renderNFT(b *strings.Builder, ipv6 bool, allowedCounter string) {
	fmt.Fprintln(b, " chain guest {")
	fmt.Fprintln(b, "  ct state { invalid, untracked } jump denied")
	fmt.Fprintf(b, "  meta nfproto ipv4 ip saddr != %s jump denied\n", g.Guest4)
	if ipv6 {
		fmt.Fprintf(b, "  meta nfproto ipv6 ip6 saddr != %s jump denied\n", g.Guest6)
	} else {
		fmt.Fprintln(b, "  meta nfproto ipv6 jump denied")
	}
	fmt.Fprintln(b, "  meta nfproto ipv4 ip hdrlength != 5 jump denied\n  exthdr rt exists jump denied")
	fmt.Fprintln(b, "  meta l4proto != { tcp, udp } jump denied\n  th sport 0 jump denied\n  th dport 0 jump denied")
	// Only the reply direction of a published connection may use the mark
	// at guest ingress. The mask preserves such flows across live updates.
	if !g.PreservePublished {
		fmt.Fprintf(b, "  ct direction reply ct mark 0x%08x accept\n", g.GenerationMark|65535)
	} else {
		fmt.Fprintln(b, "  ct direction reply ct mark & 0x0000ffff == 0x0000ffff accept")
	}
	fmt.Fprintf(b, "  ct direction original ct mark & 0xffff0000 == 0x%08x ct mark & 0x0000ffff != 0xffff accept\n", g.GenerationMark)
	for _, r := range g.AllowRules {
		family := "ip"
		if r.IPv6 {
			family = "ip6"
		}
		fmt.Fprintf(b, "  ct direction original %s daddr ", family)
		if r.DomainSet != "" {
			b.WriteByte('@')
			b.WriteString(r.DomainSet)
		} else {
			fmt.Fprint(b, r.CIDR)
		}
		fmt.Fprintf(b, " meta l4proto %s %s dport { ", r.Protocol, r.Protocol)
		writePorts(b, r.Ports)
		fmt.Fprintf(b, " } ct mark set 0x%08x counter name %s log prefix \"%s\" group %d snaplen 128 queue-threshold 1 accept\n", r.Mark, allowedCounter, r.LogPrefix, r.LogGroup)
	}
	fmt.Fprintln(b, "  jump denied\n }")
}

func (f *ForwardChainIR) renderNFT(b *strings.Builder, ipv6 bool, publishedMatch string) {
	generation := f.GenerationMark
	fmt.Fprintln(b, " chain forward {\n  type filter hook forward priority 0; policy drop;\n  ct state { invalid, untracked } drop")
	fmt.Fprintf(b, "  iifname \"tap0\" oifname \"uplink\" ct direction original ct mark & 0xffff0000 == 0x%08x ct mark & 0x0000ffff != 0xffff accept\n", generation)
	if !f.PreservePublished {
		fmt.Fprintf(b, "  iifname \"tap0\" oifname \"uplink\" ct direction reply ct mark 0x%08x ct state established accept\n", generation|65535)
	} else {
		fmt.Fprintln(b, "  iifname \"tap0\" oifname \"uplink\" ct direction reply ct mark & 0x0000ffff == 0x0000ffff ct state established accept")
	}
	fmt.Fprintf(b, "  iifname \"uplink\" oifname \"tap0\" ct direction reply ct mark & 0xffff0000 == 0x%08x ct state established accept\n", generation)
	// Related TCP/UDP is not authorized; only ICMP errors from marked flows.
	fmt.Fprintf(b, "  iifname \"uplink\" oifname \"tap0\" ct mark & 0xffff0000 == 0x%08x ct state related ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept\n", generation)
	if ipv6 {
		fmt.Fprintf(b, "  iifname \"uplink\" oifname \"tap0\" ct mark & 0xffff0000 == 0x%08x ct state related meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept\n", generation)
	}
	publish := func(match string) {
		fmt.Fprintf(b, "  iifname \"uplink\" oifname \"tap0\" ip daddr %s ct direction original ct state new tcp dport %s ct mark set 0x%08x accept\n", f.Guest4, match, generation|65535)
		if ipv6 {
			fmt.Fprintf(b, "  iifname \"uplink\" oifname \"tap0\" ip6 saddr %s ip6 daddr %s ct direction original ct state new tcp dport %s ct mark set 0x%08x accept\n", f.UplinkHost6, f.Guest6, match, generation|65535)
		}
	}
	if publishedMatch != "" {
		publish(publishedMatch)
	} else {
		for _, p := range f.PublishedSingleTCP {
			publish(strconv.Itoa(int(p)))
		}
	}
	// Inbound established packets must retain a publication mark.
	if !f.PreservePublished {
		fmt.Fprintf(b, "  iifname \"uplink\" oifname \"tap0\" ct direction original ct mark 0x%08x ct state established accept\n", generation|65535)
	} else {
		fmt.Fprintln(b, "  iifname \"uplink\" oifname \"tap0\" ct direction original ct mark & 0x0000ffff == 0x0000ffff ct state established accept")
	}
	fmt.Fprintln(b, "  iifname \"tap0\" jump denied\n }\n}")
}
