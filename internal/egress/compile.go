package egress

import (
	"fmt"
	"net/netip"
	"slices"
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
	if t.MaxDomainSetElements > DomainSetElementLimit {
		return nil, fmt.Errorf("maxDomainSetElements exceeds %d", DomainSetElementLimit)
	}
	if err := t.ConnLimit.validateCaptured(); err != nil {
		return nil, err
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
	t.ConnLimit = t.ConnLimit.Normalize()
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
	ir, err := CompileIR(ceiling, captured, t)
	if err != nil {
		return RulesetPlan{}, err
	}
	return ir.ToRulesetPlan(), nil
}

// CompileIR authorizes the captured policy against the current ceiling and
// topology, then projects the namespace rules without formatting a script.
func CompileIR(ceiling Ceiling, captured Captured, t Topology) (NamespaceIR, error) {
	t.ConnLimit = t.ConnLimit.Normalize()
	ps, err := topologyProtection(t)
	if err != nil {
		return NamespaceIR{}, err
	}
	if captured.IPv6 != t.Guest6.IsValid() {
		return NamespaceIR{}, fmt.Errorf("IPv6 policy requires matching routed topology")
	}
	// CheckRestore normalizes the combined inventory. Adding protection may
	// invalidate a capture, never silently narrow it.
	ceiling.Protected = append(slices.Clip(ceiling.Protected), ps...)
	if err = CheckRestore(ceiling.WithSlotIsolation(t), captured); err != nil {
		return NamespaceIR{}, err
	}
	return projectNamespace(captured, t)
}

// Reconstruct derives the deterministic projection of an already applied,
// root-owned capture without consulting today's admission ceiling. It grants no
// installation authority: callers must verify the original receipt, namespace
// identity and observed native enforcement digest. New installs/restores use
// Compile with the current root ceiling instead.
func Reconstruct(captured Captured, t Topology) (RulesetPlan, error) {
	ir, err := ReconstructIR(captured, t)
	if err != nil {
		return RulesetPlan{}, err
	}
	return ir.ToRulesetPlan(), nil
}

// ReconstructLegacyDomainSets is Reconstruct for existing receipts bound to
// the original 32-element timeout sets. It must not be used for new installs.
func ReconstructLegacyDomainSets(captured Captured, t Topology) (RulesetPlan, error) {
	t.MaxDomainSetElements = LegacyDomainSetElements
	return Reconstruct(captured, t)
}

// ReconstructIR is the typed projection of an already applied capture, with
// the same custody and receipt requirements as Reconstruct.
func ReconstructIR(captured Captured, t Topology) (NamespaceIR, error) {
	if _, err := topologyProtection(t); err != nil {
		return NamespaceIR{}, err
	}
	if captured.IPv6 != t.Guest6.IsValid() {
		return NamespaceIR{}, fmt.Errorf("IPv6 policy requires matching routed topology")
	}
	if err := ValidateCaptured(captured); err != nil {
		return NamespaceIR{}, err
	}
	isolation := t.SlotIsolation()
	if overlapsDestinations(captured.Effective, isolation) || overlapsDestinations(captured.DNS, isolation) {
		return NamespaceIR{}, ErrIncompatible
	}
	return projectNamespace(captured, t)
}

// NormalizePublishedTCPRanges bounds declarations, not the number of covered
// ports. A node may supply both singleton application ports and intervals.
func NormalizePublishedTCPRanges(ranges []PortRange) ([]PortRange, error) {
	if len(ranges) > MaxRules {
		return nil, ErrExpansion
	}
	return ports(ranges)
}

func projectNamespace(captured Captured, t Topology) (NamespaceIR, error) {
	workload, err := subtract(captured.Effective, captured.DNS)
	if err != nil {
		return NamespaceIR{}, err
	}
	domainSets, err := ProjectDomainSets(captured)
	if err != nil {
		return NamespaceIR{}, err
	}
	if t.MaxDomainSetElements != 0 {
		for i := range domainSets {
			domainSets[i].MaxSize = t.MaxDomainSetElements
		}
	}
	generation := t.Generation << 16
	ir := NamespaceIR{
		CompilerVersion: CompilerVersion,
		PolicyDigest:    captured.Digest,
		IPv6:            captured.IPv6,
		Counters:        [3]string{"denied_packets", "audit_suppressed", "allowed_flows"},
		DomainSets:      domainSets,
		Denied: DeniedAuditIR{
			RatePerSecond: t.DenyEventsPerSecond, Burst: t.DenyEventsPerSecond,
			Generation: t.Generation, LogGroup: t.LogGroup,
		},
		Guest: GuestChainIR{
			Guest4: t.Guest4, Guest6: t.Guest6, Generation: t.Generation,
			GenerationMark: generation, PreservePublished: t.PreservePublished,
			ConnLimit: t.ConnLimit,
		},
		Forward: ForwardChainIR{
			Guest4: t.Guest4, Guest6: t.Guest6, UplinkHost6: t.UplinkHost6,
			GenerationMark: generation, PreservePublished: t.PreservePublished,
		},
		ARP: ARPChainIR{Guest4: t.Guest4, Gateway4: t.Gateway4},
	}
	if ir.IPv6 {
		ir.Neighbor = projectNeighbor("neighbor", t.Guest6, t.Gateway6)
		ir.UplinkNeighbor = projectNeighbor("uplink_neighbor", t.UplinkHost6, t.UplinkPeer6)
	}
	if len(t.PublishedTCPRanges) != 0 {
		combined := make([]PortRange, 0, len(t.PublishedTCPRanges)+len(t.PublishedTCP))
		combined = append(combined, t.PublishedTCPRanges...)
		for _, p := range t.PublishedTCP {
			combined = append(combined, PortRange{p, p})
		}
		ir.Forward.PublishedRanges, err = ports(combined)
		if err != nil {
			return NamespaceIR{}, err
		}
	} else {
		published := slices.Clone(t.PublishedTCP)
		slices.Sort(published)
		ir.Forward.PublishedSingleTCP = slices.Compact(published)
	}

	broker := captured.HasBroker()
	proxyDNS := len(captured.Domains) > 0 || broker
	dnsClass := captured.DNS
	gw4 := netip.PrefixFrom(t.Gateway4, 32)
	if proxyDNS {
		// Enforce domain/SNI filtering through the slot DNS proxy, not
		// direct access to upstream resolvers.
		dnsClass = []Rule{
			{CIDR: gw4, Protocol: TCP, Ports: []PortRange{{53, 53}}},
			{CIDR: gw4, Protocol: UDP, Ports: []PortRange{{53, 53}}},
		}
	}
	var brokerClass []Rule
	if broker {
		// The helper DNATs only these granted TLS origin ports to its
		// selective-SNI broker. Keep them as individual ports.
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
		brokerClass = []Rule{{CIDR: gw4, Protocol: TCP, Ports: portRanges}}
	}
	count := len(captured.Infrastructure) + len(dnsClass) + len(brokerClass) + len(workload) + len(domainSets)
	if count >= 65535 {
		return NamespaceIR{}, ErrExpansion
	}
	if count != 0 {
		ir.Guest.AllowRules = make([]AllowRuleIR, 0, count)
	}
	add := func(r AllowRuleIR) {
		r.Number = uint32(len(ir.Guest.AllowRules) + 1)
		r.Mark = generation | r.Number
		r.LogPrefix = fmt.Sprintf("cg1:%d:%d", t.Generation, r.Number)
		r.LogGroup = t.LogGroup
		ir.Guest.AllowRules = append(ir.Guest.AllowRules, r)
	}
	for _, class := range []struct {
		name     string
		rules    []Rule
		captured bool // The IR must own its port selections.
	}{
		{"infrastructure", captured.Infrastructure, true},
		{"dns", dnsClass, !proxyDNS},
		{"broker", brokerClass, false},
		{"workload", workload, false},
	} {
		for _, r := range class.rules {
			id := digest(struct {
				Class string
				Rule  Rule
			}{class.name, r})
			ps := r.Ports
			if class.captured {
				ps = slices.Clone(ps)
			}
			add(AllowRuleIR{ID: id, Class: class.name, IPv6: r.CIDR.Addr().Is6(), CIDR: r.CIDR, Protocol: r.Protocol, Ports: ps})
		}
	}
	for _, ds := range domainSets {
		add(AllowRuleIR{ID: ds.RuleID, Class: "workload", IPv6: ds.Family == "ipv6", DomainSet: ds.Name, Protocol: ds.Protocol, Ports: ds.Ports})
	}
	return ir, nil
}

func projectNeighbor(name string, source, gateway netip.Addr) *NeighborChainIR {
	a := gateway.As16()
	multicast := [16]byte{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, a[13], a[14], a[15]}
	return &NeighborChainIR{Name: name, Source: source, Gateway: gateway, Multicast: netip.AddrFrom16(multicast)}
}
