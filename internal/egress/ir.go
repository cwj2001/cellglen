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
	ConnLimit         *ConnLimit
	// LegacyConnLimit is set only when reconstructing a receipt whose guest
	// chain charged local service connections against the shared budget.
	LegacyConnLimit bool
	AllowRules      []AllowRuleIR
}

// BypassesConnLimit identifies exact local service allows to render before
// the shared budget. The allows still mark, count and audit the flows.
func (ir *NamespaceIR) BypassesConnLimit(r *AllowRuleIR) bool {
	if ir.Guest.ConnLimit == nil || ir.Guest.LegacyConnLimit || r.DomainSet != "" {
		return false
	}
	switch r.Class {
	case "infrastructure", "dns", "broker":
		return r.CIDR == netip.PrefixFrom(ir.ARP.Gateway4, 32) ||
			ir.Neighbor != nil && r.CIDR == netip.PrefixFrom(ir.Neighbor.Gateway, 128)
	default:
		return false
	}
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

func isNFTIPv6(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.Zone() == ""
}

// ValidateHeader checks the compiler version and addresses read by either
// adapter. Each adapter checks sets and allow rules as it walks them.
func (ir *NamespaceIR) ValidateHeader() error {
	if ir == nil {
		return fmt.Errorf("missing compiled namespace IR")
	}
	if ir.CompilerVersion != CompilerVersion {
		return fmt.Errorf("unsupported namespace compiler version %d", ir.CompilerVersion)
	}
	if !ir.Guest.Guest4.Is4() {
		return fmt.Errorf("namespace guest requires an IPv4 address")
	}
	if err := ir.Guest.ConnLimit.validateCaptured(); err != nil {
		return err
	}
	if !ir.ARP.Guest4.Is4() || !ir.ARP.Gateway4.Is4() {
		return fmt.Errorf("namespace ARP requires IPv4 guest and gateway addresses")
	}
	if ir.IPv6 {
		if !isNFTIPv6(ir.Guest.Guest6) {
			return fmt.Errorf("namespace guest requires an IPv6 address")
		}
		for _, n := range []struct {
			name     string
			neighbor *NeighborChainIR
		}{
			{"guest", ir.Neighbor},
			{"uplink", ir.UplinkNeighbor},
		} {
			if n.neighbor == nil {
				return fmt.Errorf("missing namespace %s neighbor chain", n.name)
			}
			if !isNFTIPv6(n.neighbor.Source) || !isNFTIPv6(n.neighbor.Gateway) || !isNFTIPv6(n.neighbor.Multicast) {
				return fmt.Errorf("namespace %s neighbor chain requires IPv6 addresses", n.name)
			}
		}
	}
	f := &ir.Forward
	if len(f.PublishedRanges) != 0 || len(f.PublishedSingleTCP) != 0 {
		if !f.Guest4.Is4() {
			return fmt.Errorf("namespace forward chain requires an IPv4 guest address")
		}
		if ir.IPv6 && (!isNFTIPv6(f.Guest6) || !isNFTIPv6(f.UplinkHost6)) {
			return fmt.Errorf("namespace forward chain requires IPv6 guest and uplink addresses")
		}
	}
	return nil
}

// ValidateNFT checks the fields needed to declare the domain set.
func (s *DomainSetSpec) ValidateNFT() error {
	if s.Family != "ipv4" && s.Family != "ipv6" {
		return fmt.Errorf("namespace domain set %q has invalid family %q", s.Name, s.Family)
	}
	if s.MaxSize == 0 {
		return fmt.Errorf("namespace domain set %q has zero capacity", s.Name)
	}
	if s.MaxSize > DomainSetElementLimit {
		return fmt.Errorf("namespace domain set %q exceeds capacity limit %d", s.Name, DomainSetElementLimit)
	}
	return nil
}

// ValidateNFT checks the rule fields; adapters check the family of the
// referenced set in their own domain set lookup.
func (r *AllowRuleIR) ValidateNFT() error {
	if r.DomainSet == "" {
		addr := r.CIDR.Addr()
		if !r.CIDR.IsValid() || (r.IPv6 && !isNFTIPv6(addr)) || (!r.IPv6 && !addr.Is4()) {
			return fmt.Errorf("namespace allow rule %d has invalid CIDR for its family", r.Number)
		}
	} else if r.CIDR.IsValid() {
		return fmt.Errorf("namespace allow rule %d has both a domain set and CIDR", r.Number)
	}
	if r.Protocol != TCP && r.Protocol != UDP {
		return fmt.Errorf("namespace allow rule %d has unsupported protocol %q", r.Number, r.Protocol)
	}
	return nil
}

// ToRulesetPlan preserves the version 1 receipt's text and JSON projection.
// It returns an empty plan for malformed IR. A valid plan and its IR share
// read-only domain set specifications.
func (ir *NamespaceIR) ToRulesetPlan() RulesetPlan {
	script, match := ir.renderNFT()
	if script == "" {
		return RulesetPlan{}
	}
	identities := make([]RuleIdentity, 1, 1+len(ir.Guest.AllowRules))
	identities[0] = RuleIdentity{0, "terminal-deny", "deny"}
	for _, r := range ir.Guest.AllowRules {
		identities = append(identities, RuleIdentity{int(r.Number), r.ID, r.Class})
	}
	plan := RulesetPlan{
		CompilerVersion: ir.CompilerVersion, PolicyDigest: ir.PolicyDigest,
		NamespaceNFT: script, PublishedTCPMatch: match,
		Rules: identities, DomainSets: ir.DomainSets, ConnLimit: ir.Guest.ConnLimit.Normalize(), IR: ir,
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

// RenderNFT renders the byte-stable version 1 nft transaction, or no script
// for malformed IR.
func (ir *NamespaceIR) RenderNFT() string {
	script, _ := ir.renderNFT()
	return script
}

// RenderForwardUpdate replaces only the forward hook's rules. The rest of
// the installed table, in particular its live timeout sets, stays in place.
func (ir *NamespaceIR) RenderForwardUpdate() string {
	if ir.ValidateHeader() != nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("flush chain inet cellglen_egress forward\ntable inet cellglen_egress {\n")
	ir.Forward.renderNFT(&b, ir.IPv6, ir.publishedMatch())
	return b.String()
}

func (ir *NamespaceIR) renderNFT() (script, publishedMatch string) {
	if err := ir.ValidateHeader(); err != nil {
		return "", ""
	}
	var b strings.Builder
	fmt.Fprintln(&b, "add table inet cellglen_egress\nflush table inet cellglen_egress\ntable inet cellglen_egress {")
	for _, name := range ir.Counters {
		fmt.Fprintf(&b, " counter %s {}\n", name)
	}
	var domainIPv6 map[string]bool
	if len(ir.DomainSets) != 0 {
		domainIPv6 = make(map[string]bool, len(ir.DomainSets))
	}
	for i := range ir.DomainSets {
		ds := &ir.DomainSets[i]
		if err := ds.ValidateNFT(); err != nil {
			return "", ""
		}
		nftType := "ipv4_addr"
		ipv6 := ds.Family == "ipv6"
		if ipv6 {
			nftType = "ipv6_addr"
		}
		domainIPv6[ds.Name] = ipv6
		fmt.Fprintf(&b, " set %s {\n  type %s\n  flags timeout\n  size %d\n }\n", ds.Name, nftType, ds.MaxSize)
	}
	if ir.IPv6 {
		ir.Neighbor.renderNFT(&b)
		ir.UplinkNeighbor.renderNFT(&b)
	}
	d := ir.Denied
	fmt.Fprintf(&b, " chain denied_log {\n  limit rate %d/second burst %d packets log prefix \"cg1:%d:0\" group %d snaplen 128 queue-threshold 1 return\n  counter name %s\n }\n", d.RatePerSecond, d.Burst, d.Generation, d.LogGroup, ir.Counters[1])
	fmt.Fprintf(&b, " chain denied {\n  counter name %s jump denied_log\n  drop\n }\n", ir.Counters[0])
	if !ir.renderGuestNFT(&b, domainIPv6) {
		return "", ""
	}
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
	publishedMatch = ir.publishedMatch()
	ir.Forward.renderNFT(&b, ir.IPv6, publishedMatch)
	fmt.Fprintln(&b, "add table arp cellglen_egress\nflush table arp cellglen_egress\ntable arp cellglen_egress {\n chain input {\n  type filter hook input priority 0; policy drop;\n  iifname != \"tap0\" accept")
	fmt.Fprintf(&b, "  arp operation { request, reply } arp saddr ip %s arp daddr ip %s accept\n }\n}\n", ir.ARP.Guest4, ir.ARP.Gateway4)
	return b.String(), publishedMatch
}

func (n *NeighborChainIR) renderNFT(b *strings.Builder) {
	fmt.Fprintf(b, " chain %s {\n", n.Name)
	fmt.Fprintf(b, "  ip6 saddr %s ip6 daddr { %s, %s } ip6 hoplimit 255 icmpv6 type nd-neighbor-solicit icmpv6 code 0 @th,64,128 0x%x accept\n", n.Source, n.Gateway, n.Multicast, n.Gateway.As16())
	fmt.Fprintf(b, "  ip6 saddr %s ip6 daddr %s ip6 hoplimit 255 icmpv6 type nd-neighbor-advert icmpv6 code 0 @th,64,128 0x%x accept\n }\n", n.Source, n.Gateway, n.Source.As16())
}

func (ir *NamespaceIR) renderGuestNFT(b *strings.Builder, domainIPv6 map[string]bool) bool {
	g := &ir.Guest
	fmt.Fprintln(b, " chain guest {")
	fmt.Fprintln(b, "  ct state { invalid, untracked } jump denied")
	fmt.Fprintf(b, "  meta nfproto ipv4 ip saddr != %s jump denied\n", g.Guest4)
	if ir.IPv6 {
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
	// Keep exact local service grants out of the shared NEW-packet budget
	// without adding any verdict for otherwise unauthorized destinations.
	if l := g.ConnLimit; l != nil {
		if !ir.renderGuestAllows(b, domainIPv6, true) {
			return false
		}
		// Check the rate before allocating conncount state.
		if l.NewConnsPerSecond != 0 {
			fmt.Fprintf(b, "  ct direction original ct state new limit rate over %d/second burst %d packets jump denied\n", l.NewConnsPerSecond, l.NewConnsBurst)
		}
		if l.MaxConcurrentConns != 0 {
			fmt.Fprintf(b, "  ct direction original ct state new ct count over %d jump denied\n", l.MaxConcurrentConns)
		}
	}
	if !ir.renderGuestAllows(b, domainIPv6, false) {
		return false
	}
	fmt.Fprintln(b, "  jump denied\n }")
	return true
}

func (ir *NamespaceIR) renderGuestAllows(b *strings.Builder, domainIPv6 map[string]bool, bypass bool) bool {
	for i := range ir.Guest.AllowRules {
		r := &ir.Guest.AllowRules[i]
		if ir.BypassesConnLimit(r) != bypass {
			continue
		}
		if len(r.Ports) == 0 || r.ValidateNFT() != nil {
			return false
		}
		family := "ip"
		if r.IPv6 {
			family = "ip6"
		}
		fmt.Fprintf(b, "  ct direction original %s daddr ", family)
		if r.DomainSet != "" {
			setIPv6, ok := domainIPv6[r.DomainSet]
			if !ok || setIPv6 != r.IPv6 {
				return false
			}
			b.WriteByte('@')
			b.WriteString(r.DomainSet)
		} else {
			fmt.Fprint(b, r.CIDR)
		}
		fmt.Fprintf(b, " meta l4proto %s %s dport { ", r.Protocol, r.Protocol)
		writePorts(b, r.Ports)
		fmt.Fprintf(b, " } ct mark set 0x%08x counter name %s log prefix \"%s\" group %d snaplen 128 queue-threshold 1 accept\n", r.Mark, ir.Counters[2], r.LogPrefix, r.LogGroup)
	}
	return true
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
