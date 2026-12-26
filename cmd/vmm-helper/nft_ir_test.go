package main

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
	"golang.org/x/sys/unix"
)

func namespaceIRFixture() *egress.NamespaceIR {
	guest4 := netip.MustParseAddr("192.0.2.2")
	guest6 := netip.MustParseAddr("2001:db8:1::2")
	uplink6 := netip.MustParseAddr("2001:db8:2::2")
	ports := []egress.PortRange{{443, 443}}
	return &egress.NamespaceIR{
		CompilerVersion: egress.CompilerVersion,
		IPv6:            true,
		Counters:        [3]string{"denied_packets", "audit_suppressed", "allowed_flows"},
		DomainSets: []egress.DomainSetSpec{
			{Name: "cg_d4_0000", Family: "ipv4", MaxSize: 32, Protocol: egress.TCP, Ports: ports},
			{Name: "cg_d6_0000", Family: "ipv6", MaxSize: 32, Protocol: egress.TCP, Ports: ports},
		},
		Neighbor: &egress.NeighborChainIR{
			Name: "neighbor", Source: guest6, Gateway: netip.MustParseAddr("2001:db8:1::1"), Multicast: netip.MustParseAddr("ff02::1:ff00:1"),
		},
		UplinkNeighbor: &egress.NeighborChainIR{
			Name: "uplink_neighbor", Source: uplink6, Gateway: netip.MustParseAddr("2001:db8:2::3"), Multicast: netip.MustParseAddr("ff02::1:ff00:3"),
		},
		Denied: egress.DeniedAuditIR{RatePerSecond: 10, Burst: 10, Generation: 1, LogGroup: 1},
		Guest: egress.GuestChainIR{
			Guest4: guest4, Guest6: guest6, Generation: 1, GenerationMark: 1 << 16,
			AllowRules: []egress.AllowRuleIR{
				{Number: 1, CIDR: netip.MustParsePrefix("198.51.100.0/24"), Protocol: egress.UDP, Ports: ports, Mark: 65537, LogPrefix: "cg1:1:1", LogGroup: 1},
				{Number: 2, IPv6: true, CIDR: netip.MustParsePrefix("2001:db8:3::/64"), Protocol: egress.TCP, Ports: ports, Mark: 65538, LogPrefix: "cg1:1:2", LogGroup: 1},
				{Number: 3, DomainSet: "cg_d4_0000", Protocol: egress.TCP, Ports: ports, Mark: 65539, LogPrefix: "cg1:1:3", LogGroup: 1},
				{Number: 4, IPv6: true, DomainSet: "cg_d6_0000", Protocol: egress.TCP, Ports: ports, Mark: 65540, LogPrefix: "cg1:1:4", LogGroup: 1},
			},
		},
		Forward: egress.ForwardChainIR{
			Guest4: guest4, Guest6: guest6, UplinkHost6: uplink6, GenerationMark: 1 << 16,
			PublishedRanges: []egress.PortRange{{8000, 8010}},
		},
		ARP: egress.ARPChainIR{Guest4: guest4, Gateway4: netip.MustParseAddr("192.0.2.1")},
	}
}

func TestMalformedNamespaceIR(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.5")
	v6 := netip.MustParseAddr("2001:db8::5")
	for _, tc := range []struct {
		name string
		edit func(*egress.NamespaceIR)
		want string
	}{
		{"nil_ir", nil, "missing compiled namespace IR"},
		{"compiler_version", func(ir *egress.NamespaceIR) { ir.CompilerVersion++ }, "compiler version"},
		{"domain_set_family", func(ir *egress.NamespaceIR) { ir.DomainSets[0].Family = "inet" }, "invalid family"},
		{"domain_set_size", func(ir *egress.NamespaceIR) { ir.DomainSets[0].MaxSize = 0 }, "zero capacity"},
		{"domain_set_oversize", func(ir *egress.NamespaceIR) { ir.DomainSets[0].MaxSize = 1025 }, "capacity limit"},
		{"guest_ipv4", func(ir *egress.NamespaceIR) { ir.Guest.Guest4 = v6 }, "guest requires an IPv4 address"},
		{"guest_ipv6", func(ir *egress.NamespaceIR) { ir.Guest.Guest6 = v4 }, "guest requires an IPv6 address"},
		{"arp_guest", func(ir *egress.NamespaceIR) { ir.ARP.Guest4 = v6 }, "ARP requires IPv4"},
		{"arp_gateway", func(ir *egress.NamespaceIR) { ir.ARP.Gateway4 = netip.Addr{} }, "ARP requires IPv4"},
		{"forward_guest_ipv4", func(ir *egress.NamespaceIR) { ir.Forward.Guest4 = v6 }, "forward chain requires an IPv4"},
		{"forward_guest_ipv6", func(ir *egress.NamespaceIR) { ir.Forward.Guest6 = v4 }, "forward chain requires IPv6"},
		{"forward_uplink_ipv6", func(ir *egress.NamespaceIR) { ir.Forward.UplinkHost6 = v4 }, "forward chain requires IPv6"},
		{"nil_neighbor", func(ir *egress.NamespaceIR) { ir.Neighbor = nil }, "missing namespace guest neighbor"},
		{"nil_uplink_neighbor", func(ir *egress.NamespaceIR) { ir.UplinkNeighbor = nil }, "missing namespace uplink neighbor"},
		{"neighbor_source", func(ir *egress.NamespaceIR) { ir.Neighbor.Source = v4 }, "guest neighbor chain requires IPv6"},
		{"neighbor_gateway", func(ir *egress.NamespaceIR) { ir.Neighbor.Gateway = netip.Addr{} }, "guest neighbor chain requires IPv6"},
		{"neighbor_multicast", func(ir *egress.NamespaceIR) { ir.Neighbor.Multicast = v4 }, "guest neighbor chain requires IPv6"},
		{"uplink_neighbor_source", func(ir *egress.NamespaceIR) { ir.UplinkNeighbor.Source = v4 }, "uplink neighbor chain requires IPv6"},
		{"uplink_neighbor_gateway", func(ir *egress.NamespaceIR) { ir.UplinkNeighbor.Gateway = v4 }, "uplink neighbor chain requires IPv6"},
		{"uplink_neighbor_multicast", func(ir *egress.NamespaceIR) { ir.UplinkNeighbor.Multicast = v4 }, "uplink neighbor chain requires IPv6"},
		{"missing_domain_set", func(ir *egress.NamespaceIR) { ir.Guest.AllowRules[2].DomainSet = "cg_d4_0001" }, "unknown namespace domain set"},
		{"ipv4_rule_ipv6_set", func(ir *egress.NamespaceIR) { ir.Guest.AllowRules[2].DomainSet = ir.DomainSets[1].Name }, "does not match allow rule"},
		{"ipv6_rule_ipv4_set", func(ir *egress.NamespaceIR) { ir.Guest.AllowRules[3].DomainSet = ir.DomainSets[0].Name }, "does not match allow rule"},
		{"invalid_cidr", func(ir *egress.NamespaceIR) { ir.Guest.AllowRules[0].CIDR = netip.Prefix{} }, "invalid CIDR"},
		{"ambiguous_destination", func(ir *egress.NamespaceIR) { ir.Guest.AllowRules[0].DomainSet = ir.DomainSets[0].Name }, "both a domain set and CIDR"},
		{"ipv4_rule_ipv6_cidr", func(ir *egress.NamespaceIR) { ir.Guest.AllowRules[0].CIDR = netip.PrefixFrom(v6, 128) }, "invalid CIDR"},
		{"ipv6_rule_ipv4_cidr", func(ir *egress.NamespaceIR) { ir.Guest.AllowRules[1].CIDR = netip.PrefixFrom(v4, 32) }, "invalid CIDR"},
		{"allow_protocol", func(ir *egress.NamespaceIR) { ir.Guest.AllowRules[0].Protocol = "icmp" }, "unsupported protocol"},
		{"allow_missing_ports", func(ir *egress.NamespaceIR) { ir.Guest.AllowRules[0].Ports = nil }, "has no ports"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ir *egress.NamespaceIR
			if tc.edit != nil {
				ir = namespaceIRFixture()
				tc.edit(ir)
			}
			if got, err := lowerNamespaceIRNetlink(ir, namespaceNATIR{}); got != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("lowerNamespaceIRNetlink returned spec=%t, error=%v; want no spec and error containing %q", got != nil, err, tc.want)
			}
			if script := ir.RenderNFT(); script != "" {
				t.Errorf("RenderNFT emitted a script for malformed IR")
			}
			if plan := ir.ToRulesetPlan(); plan.NamespaceNFT != "" || plan.Digest != "" || plan.IR != nil {
				t.Errorf("ToRulesetPlan returned a usable plan for malformed IR")
			}
		})
	}
}

func TestMalformedNamespaceNATIR(t *testing.T) {
	ir := namespaceIRFixture()
	plan := ir.ToRulesetPlan()
	if plan.NamespaceNFT == "" {
		t.Fatal("fixture did not emit a namespace filter script")
	}
	for _, tc := range []struct {
		name string
		edit func(*namespaceDNATRuleIR)
		want string
	}{
		{"destination", func(r *namespaceDNATRuleIR) { r.Dest4 = ir.Guest.Guest6 }, "requires IPv4"},
		{"target", func(r *namespaceDNATRuleIR) { r.TargetAddr = netip.Addr{} }, "requires IPv4"},
		{"protocol", func(r *namespaceDNATRuleIR) { r.Protocol = unix.IPPROTO_ICMP }, "unsupported DNAT protocol"},
		{"missing_published_ports", func(r *namespaceDNATRuleIR) { r.PublishedPorts = nil }, "requires published ports"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := namespaceDNATRuleIR{
				InIf: "uplink", Dest4: netip.MustParseAddr("203.0.113.2"), Protocol: unix.IPPROTO_TCP,
				PublishedPorts: ir.Forward.PublishedRanges, TargetAddr: ir.Forward.Guest4,
			}
			tc.edit(&r)
			nat := namespaceNATIR{Prerouting: []namespaceDNATRuleIR{r}}
			if got, err := lowerNamespaceIRNetlink(ir, nat); got != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("lowerNamespaceIRNetlink returned spec=%t, error=%v; want no spec and error containing %q", got != nil, err, tc.want)
			}
			if script := namespacePlanScript(plan, nat); script != "" {
				t.Errorf("namespacePlanScript emitted a script for malformed NAT IR")
			}
		})
	}
}
