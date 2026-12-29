package main

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

type namespaceDNATRuleIR struct {
	InIf           string
	Dest4          netip.Addr
	Protocol       byte
	PublishedPorts []egress.PortRange // Address-only publication.
	SinglePort     uint16
	TargetAddr     netip.Addr
	TargetPort     uint16 // Zero for address-only publication.
}

type namespaceNATIR struct {
	Prerouting []namespaceDNATRuleIR
}

func (r *namespaceDNATRuleIR) validate() error {
	if r.InIf == "" {
		return errors.New("DNAT requires input interface")
	}
	if !r.Dest4.Is4() || !r.TargetAddr.Is4() {
		return errors.New("DNAT requires IPv4 destination and target addresses")
	}
	if r.Protocol != unix.IPPROTO_TCP && r.Protocol != unix.IPPROTO_UDP {
		return fmt.Errorf("unsupported DNAT protocol %d", r.Protocol)
	}
	if r.TargetPort == 0 && len(r.PublishedPorts) == 0 {
		return errors.New("address-only DNAT requires published ports")
	}
	if r.TargetPort != 0 && r.SinglePort == 0 {
		return errors.New("port-translating DNAT requires non-zero match port")
	}
	return nil
}

func buildNamespaceNATIR(plan egress.RulesetPlan, host, peer string, published, locals, brokerPorts []uint16, policy egress.Captured) (namespaceNATIR, error) {
	if plan.IR == nil {
		return namespaceNATIR{}, errors.New("missing compiled namespace IR")
	}
	host4, err := netip.ParseAddr(host)
	if err != nil || !host4.Is4() {
		return namespaceNATIR{}, errors.New("invalid slot host IPv4 address")
	}
	peer4, err := netip.ParseAddr(peer)
	if err != nil || !peer4.Is4() {
		return namespaceNATIR{}, errors.New("invalid slot peer IPv4 address")
	}
	proxyDNS := len(policy.Domains) > 0 || policy.HasBroker()
	if proxyDNS && slices.Contains(locals, 53) {
		return namespaceNATIR{}, errors.New("host storage port conflicts with slot DNS proxy")
	}
	broker, err := effectiveBrokerPorts(policy, brokerPorts)
	if err != nil {
		return namespaceNATIR{}, err
	}
	for _, p := range broker {
		if slices.Contains(locals, p) {
			return namespaceNATIR{}, errors.New("host storage port conflicts with slot credential broker")
		}
	}

	// The filter projection already normalized the published declaration.
	// Use exactly that selection for DNAT, not the raw input ordering.
	f := &plan.IR.Forward
	count := len(published)
	if len(f.PublishedRanges) != 0 {
		count = 1
	}
	count += len(locals) + len(broker)
	if proxyDNS {
		count += 2
	}
	var nat namespaceNATIR
	if count != 0 {
		nat.Prerouting = make([]namespaceDNATRuleIR, 0, count)
	}
	if len(f.PublishedRanges) != 0 {
		nat.Prerouting = append(nat.Prerouting, namespaceDNATRuleIR{
			InIf: "uplink", Dest4: peer4, Protocol: unix.IPPROTO_TCP,
			PublishedPorts: f.PublishedRanges, TargetAddr: f.Guest4,
		})
	} else {
		for _, p := range f.PublishedSingleTCP {
			nat.Prerouting = append(nat.Prerouting, namespaceDNATRuleIR{
				InIf: "uplink", Dest4: peer4, Protocol: unix.IPPROTO_TCP, SinglePort: p, TargetAddr: f.Guest4, TargetPort: p,
			})
		}
	}
	// Local services are reached via the fixed guest-side slot gateway.
	service := func(protocol byte, port, target uint16) {
		nat.Prerouting = append(nat.Prerouting, namespaceDNATRuleIR{
			InIf: "tap0", Dest4: plan.IR.ARP.Gateway4, Protocol: protocol, SinglePort: port, TargetAddr: host4, TargetPort: target,
		})
	}
	for _, p := range locals {
		service(unix.IPPROTO_TCP, p, p)
	}
	if proxyDNS {
		service(unix.IPPROTO_TCP, 53, firecracker.DomainDNSListenerPort)
		service(unix.IPPROTO_UDP, 53, firecracker.DomainDNSListenerPort)
	}
	for _, p := range broker {
		service(unix.IPPROTO_TCP, p, firecracker.CredentialBrokerPort)
	}
	return nat, nil
}

// namespacePlanScript is the CLI adapter. Native installation does not call it.
func namespacePlanScript(plan egress.RulesetPlan, nat namespaceNATIR) string {
	if plan.NamespaceNFT == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString(plan.NamespaceNFT)
	b.WriteString("add table inet cellglen_vmm\nflush table inet cellglen_vmm\ntable inet cellglen_vmm {\n chain prerouting { type nat hook prerouting priority dstnat; policy accept;\n")
	for i := range nat.Prerouting {
		r := &nat.Prerouting[i]
		if err := r.validate(); err != nil {
			return ""
		}
		proto := "tcp"
		if r.Protocol == unix.IPPROTO_UDP {
			proto = "udp"
		}
		if r.TargetPort == 0 {
			if plan.PublishedTCPMatch == "" {
				return ""
			}
			fmt.Fprintf(&b, "iifname %q ip daddr %s %s dport %s dnat ip to %s;\n", r.InIf, r.Dest4, proto, plan.PublishedTCPMatch, r.TargetAddr)
		} else {
			fmt.Fprintf(&b, "iifname %q ip daddr %s %s dport %d dnat ip to %s:%d;\n", r.InIf, r.Dest4, proto, r.SinglePort, r.TargetAddr, r.TargetPort)
		}
	}
	b.WriteString("}\n chain postrouting { type nat hook postrouting priority srcnat; policy accept; meta nfproto ipv4 oifname \"uplink\" masquerade; }\n}\n")
	return b.String()
}

// namespaceLowerer builds a transaction in compiler order. Anonymous sets must
// be queued immediately before their first rule, with transaction-local IDs.
type namespaceLowerer struct {
	spec  namespaceRulesetSpec
	table *nftables.Table
	chain *nftables.Chain
}

func lowerNamespaceIRNetlink(ir *egress.NamespaceIR, nat namespaceNATIR) (*namespaceRulesetSpec, error) {
	if err := ir.ValidateHeader(); err != nil {
		return nil, err
	}
	b := namespaceLowerer{}
	b.startTable(nftables.TableFamilyINet, egressdns.NFTTableName)
	for _, name := range ir.Counters {
		b.spec.counters = append(b.spec.counters, &nftables.CounterObj{Table: b.table, Name: name})
	}
	var domains map[string]*nftables.Set
	if len(ir.DomainSets) != 0 {
		domains = make(map[string]*nftables.Set, len(ir.DomainSets))
	}
	for i := range ir.DomainSets {
		ds := &ir.DomainSets[i]
		if err := ds.ValidateNFT(); err != nil {
			return nil, err
		}
		key := nftables.TypeIPAddr
		if ds.Family == "ipv6" {
			key = nftables.TypeIP6Addr
		}
		domains[ds.Name] = b.addSet(&nftables.Set{Name: ds.Name, KeyType: key, KeyByteOrder: binaryutil.BigEndian, HasTimeout: true, Size: ds.MaxSize}, nil)
	}
	if ir.IPv6 {
		b.neighbor(ir.Neighbor)
		b.neighbor(ir.UplinkNeighbor)
	}
	b.denied(ir.Denied, ir.Counters)
	if err := b.guest(ir, domains); err != nil {
		return nil, err
	}
	if err := b.filterHooks(ir); err != nil {
		return nil, err
	}
	b.arp(ir.ARP)
	if err := b.nat(nat); err != nil {
		return nil, err
	}
	return &b.spec, nil
}

func (b *namespaceLowerer) startTable(family nftables.TableFamily, name string) {
	b.table = &nftables.Table{Family: family, Name: name}
	b.spec.tables = append(b.spec.tables, b.table)
}

func (b *namespaceLowerer) startChain(name string) {
	b.addChain(&nftables.Chain{Table: b.table, Name: name})
}

func (b *namespaceLowerer) filterChain(name string, hook *nftables.ChainHook, priority *nftables.ChainPriority, policy nftables.ChainPolicy) {
	b.addChain(&nftables.Chain{Table: b.table, Name: name, Type: nftables.ChainTypeFilter, Hooknum: hook, Priority: priority, Policy: &policy})
}

func (b *namespaceLowerer) addChain(c *nftables.Chain) {
	b.chain = c
	b.spec.chains = append(b.spec.chains, c)
}

func (b *namespaceLowerer) emit(r nftExprs) {
	b.spec.rules = append(b.spec.rules, &nftables.Rule{Table: b.table, Chain: b.chain, Exprs: r})
}

func (b *namespaceLowerer) addSet(set *nftables.Set, elements []nftables.SetElement) *nftables.Set {
	set.ID = uint32(len(b.spec.sets) + 1)
	set.Table = b.table
	b.spec.sets = append(b.spec.sets, namespaceSet{set, elements, len(b.spec.rules)})
	return set
}

func (b *namespaceLowerer) anonymous(key nftables.SetDatatype, interval bool, elements []nftables.SetElement) *nftables.Set {
	set := &nftables.Set{Name: "__set%d", KeyType: key, Anonymous: true, Constant: true, Interval: interval, AutoMerge: interval}
	// Count the implicit upper boundary even when a range ends at 65535.
	if interval && !elements[len(elements)-1].IntervalEnd {
		set.Size = uint32(len(elements) + 1)
	}
	return b.addSet(set, elements)
}

func (b *namespaceLowerer) values(key nftables.SetDatatype, values ...[]byte) *nftables.Set {
	elements := make([]nftables.SetElement, len(values))
	for i, v := range values {
		elements[i].Key = v
	}
	return b.anonymous(key, false, elements)
}

func (b *namespaceLowerer) ports(r nftExprs, ports []egress.PortRange) (nftExprs, error) {
	if len(ports) == 0 {
		return nil, errors.New("namespace port match has no ports")
	}
	if len(ports) == 1 {
		p := ports[0]
		if p[0] == p[1] {
			return r.eq(be16(p[0])), nil
		}
		return r.cmp(expr.CmpOpGte, be16(p[0])).cmp(expr.CmpOpLte, be16(p[1])), nil
	}
	if !slices.ContainsFunc(ports, func(p egress.PortRange) bool { return p[0] != p[1] }) {
		elements := make([]nftables.SetElement, len(ports))
		for i, p := range ports {
			elements[i].Key = be16(p[0])
		}
		return r.lookup(b.anonymous(nftables.TypeInetService, false, elements), false), nil
	}
	// nft intervals are half-open. Include a leading outside boundary and
	// coalesce adjacent runs; the final run can reach uint16 max.
	elements := make([]nftables.SetElement, 0, 2*len(ports)+1)
	elements = append(elements, nftables.SetElement{Key: be16(0), IntervalEnd: true})
	for i, p := range ports {
		if i == 0 || ports[i-1][1]+1 != p[0] {
			elements = append(elements, nftables.SetElement{Key: be16(p[0])})
		}
		if p[1] != 65535 && (i+1 == len(ports) || p[1]+1 != ports[i+1][0]) {
			elements = append(elements, nftables.SetElement{Key: be16(p[1] + 1), IntervalEnd: true})
		}
	}
	return r.lookup(b.anonymous(nftables.TypeInetService, true, elements), false), nil
}

func (b *namespaceLowerer) neighbor(n *egress.NeighborChainIR) {
	b.startChain(n.Name)
	source, gateway := n.Source.AsSlice(), n.Gateway.AsSlice()
	base := func() nftExprs {
		return nftExprs{}.nfproto(unix.NFPROTO_IPV6).network(8, 16).eq(source).network(24, 16)
	}
	nd := func(r nftExprs, kind byte, target []byte) nftExprs {
		return r.network(7, 1).eq([]byte{255}).l4proto(unix.IPPROTO_ICMPV6).
			transport(0, 2).eq([]byte{kind, 0}).transport(8, 16).eq(target).accept()
	}
	dests := b.values(nftables.TypeIP6Addr, gateway, n.Multicast.AsSlice())
	b.emit(nd(base().lookup(dests, false), 135, gateway))
	b.emit(nd(base().eq(gateway), 136, source))
}

func (b *namespaceLowerer) denied(d egress.DeniedAuditIR, counters [3]string) {
	b.startChain("denied_log")
	r := nftExprs{&expr.Limit{Type: expr.LimitTypePkts, Unit: expr.LimitTimeSecond, Rate: uint64(d.RatePerSecond), Burst: d.Burst}}
	b.emit(r.log(fmt.Sprintf("cg1:%d:0", d.Generation), d.LogGroup).verdict(expr.VerdictReturn))
	b.emit(nftExprs{}.counter(counters[1]))
	b.startChain("denied")
	b.emit(nftExprs{}.counter(counters[0]).jump("denied_log"))
	b.emit(nftExprs{}.verdict(expr.VerdictDrop))
}

func (b *namespaceLowerer) invalidState() nftExprs {
	set := b.values(nftables.TypeCTState, native32(expr.CtStateBitINVALID), native32(expr.CtStateBitUNTRACKED))
	return nftExprs{}.ct(expr.CtKeySTATE).lookup(set, false)
}

func (b *namespaceLowerer) guest(ir *egress.NamespaceIR, domains map[string]*nftables.Set) error {
	g := &ir.Guest
	b.startChain("guest")
	b.emit(b.invalidState().jump("denied"))
	b.emit(nftExprs{}.nfproto(unix.NFPROTO_IPV4).network(12, 4).cmp(expr.CmpOpNeq, g.Guest4.AsSlice()).jump("denied"))
	v6 := nftExprs{}.nfproto(unix.NFPROTO_IPV6)
	if ir.IPv6 {
		v6 = v6.network(8, 16).cmp(expr.CmpOpNeq, g.Guest6.AsSlice())
	}
	b.emit(v6.jump("denied"))
	b.emit(nftExprs{}.nfproto(unix.NFPROTO_IPV4).network(0, 1).mask([]byte{15}).cmp(expr.CmpOpNeq, []byte{5}).jump("denied"))
	rt := &expr.Exthdr{DestRegister: 1, Type: 43, Len: 1, Flags: unix.NFT_EXTHDR_F_PRESENT, Op: expr.ExthdrOpIpv6}
	b.emit(append(nftExprs{}.nfproto(unix.NFPROTO_IPV6), rt).eq([]byte{1}).jump("denied"))
	protocols := b.values(nftables.TypeInetProto, []byte{unix.IPPROTO_TCP}, []byte{unix.IPPROTO_UDP})
	b.emit(nftExprs{}.meta(expr.MetaKeyL4PROTO).lookup(protocols, true).jump("denied"))
	b.emit(nftExprs{}.transport(0, 2).eq(be16(0)).jump("denied"))
	b.emit(nftExprs{}.transport(2, 2).eq(be16(0)).jump("denied"))
	b.emit(nftExprs{}.reply().published(g.GenerationMark, g.PreservePublished).accept())
	b.emit(nftExprs{}.originalGeneration(g.GenerationMark).accept())
	if l := g.ConnLimit; l != nil {
		if err := b.guestAllows(ir, domains, true); err != nil {
			return err
		}
		if l.NewConnsPerSecond > 0 {
			r := nftExprs{}.original().state(expr.CtStateBitNEW)
			b.emit(append(r, &expr.Limit{Type: expr.LimitTypePkts, Unit: expr.LimitTimeSecond, Rate: uint64(l.NewConnsPerSecond), Burst: l.NewConnsBurst, Over: true}).jump("denied"))
		}
		if l.MaxConcurrentConns > 0 {
			r := nftExprs{}.original().state(expr.CtStateBitNEW)
			b.emit(append(r, &expr.Connlimit{Count: l.MaxConcurrentConns, Flags: expr.NFT_CONNLIMIT_F_INV}).jump("denied"))
		}
	}
	if err := b.guestAllows(ir, domains, false); err != nil {
		return err
	}
	b.emit(nftExprs{}.jump("denied"))
	return nil
}

func (b *namespaceLowerer) guestAllows(ir *egress.NamespaceIR, domains map[string]*nftables.Set, bypass bool) error {
	g := &ir.Guest
	for i := range g.AllowRules {
		allow := &g.AllowRules[i]
		if ir.BypassesConnLimit(allow) != bypass {
			continue
		}
		if err := allow.ValidateNFT(); err != nil {
			return err
		}
		family, offset, width := byte(unix.NFPROTO_IPV4), uint32(16), uint32(4)
		if allow.IPv6 {
			family, offset, width = unix.NFPROTO_IPV6, 24, 16
		}
		r := nftExprs{}.original().nfproto(family)
		if allow.DomainSet == "" {
			r = r.destination(allow.CIDR)
		} else {
			set := domains[allow.DomainSet]
			if set == nil {
				return fmt.Errorf("unknown namespace domain set %q", allow.DomainSet)
			}
			if (set.KeyType == nftables.TypeIP6Addr) != allow.IPv6 {
				return fmt.Errorf("namespace domain set %q does not match allow rule %d address family", allow.DomainSet, allow.Number)
			}
			r = r.network(offset, width).lookup(set, false)
		}
		proto := byte(unix.IPPROTO_TCP)
		if allow.Protocol == egress.UDP {
			proto = unix.IPPROTO_UDP
		}
		r, err := b.ports(r.l4proto(proto).transport(2, 2), allow.Ports)
		if err != nil {
			return err
		}
		b.emit(r.setMark(allow.Mark).counter(ir.Counters[2]).log(allow.LogPrefix, allow.LogGroup).accept())
	}
	return nil
}

func (b *namespaceLowerer) filterHooks(ir *egress.NamespaceIR) error {
	b.filterChain("prerouting", nftables.ChainHookPrerouting, nftables.ChainPriorityMangle, nftables.ChainPolicyAccept)
	b.emit(nftExprs{}.ct(expr.CtKeySTATUS).mask(native32(1)).cmp(expr.CmpOpNeq, native32(0)).jump("denied"))
	if ir.IPv6 {
		b.emit(nftExprs{}.iif("tap0").jump(ir.Neighbor.Name))
	}
	b.emit(nftExprs{}.iif("tap0").jump("guest"))

	b.filterChain("input", nftables.ChainHookInput, nftables.ChainPriorityFilter, nftables.ChainPolicyDrop)
	if ir.IPv6 {
		b.emit(nftExprs{}.iif("tap0").jump(ir.Neighbor.Name))
		b.emit(nftExprs{}.iif("uplink").jump(ir.UplinkNeighbor.Name))
	}
	b.emit(nftExprs{}.iif("tap0").originalGeneration(ir.Guest.GenerationMark).accept())
	b.emit(nftExprs{}.iif("tap0").jump("denied"))
	b.emit(nftExprs{}.iif("lo").accept())

	b.filterChain("forward", nftables.ChainHookForward, nftables.ChainPriorityFilter, nftables.ChainPolicyDrop)
	return b.forward(ir)
}

func (b *namespaceLowerer) forward(ir *egress.NamespaceIR) error {
	f := &ir.Forward
	mark := f.GenerationMark
	out := func() nftExprs { return nftExprs{}.iif("tap0").oif("uplink") }
	in := func() nftExprs { return nftExprs{}.iif("uplink").oif("tap0") }
	b.emit(b.invalidState().verdict(expr.VerdictDrop))
	b.emit(out().originalGeneration(mark).accept())
	b.emit(out().reply().published(mark, f.PreservePublished).state(expr.CtStateBitESTABLISHED).accept())
	b.emit(in().reply().generation(mark).state(expr.CtStateBitESTABLISHED).accept())
	related := func() nftExprs { return in().generation(mark).state(expr.CtStateBitRELATED) }
	icmp := b.values(nftables.TypeICMPType, []byte{3}, []byte{11}, []byte{12})
	b.emit(related().nfproto(unix.NFPROTO_IPV4).network(9, 1).eq([]byte{unix.IPPROTO_ICMP}).transport(0, 1).lookup(icmp, false).accept())
	if ir.IPv6 {
		icmp6 := b.values(nftables.TypeICMP6Type, []byte{1}, []byte{2}, []byte{3}, []byte{4})
		b.emit(related().l4proto(unix.IPPROTO_ICMPV6).transport(0, 1).lookup(icmp6, false).accept())
	}
	match := func(r nftExprs, ports []egress.PortRange) error {
		r, err := b.ports(r.original().state(expr.CtStateBitNEW).l4proto(unix.IPPROTO_TCP).transport(2, 2), ports)
		if err != nil {
			return err
		}
		b.emit(r.setMark(mark | 65535).accept())
		return nil
	}
	publish := func(ports []egress.PortRange) error {
		if err := match(in().nfproto(unix.NFPROTO_IPV4).network(16, 4).eq(f.Guest4.AsSlice()), ports); err != nil {
			return err
		}
		if ir.IPv6 {
			return match(in().nfproto(unix.NFPROTO_IPV6).network(8, 16).eq(f.UplinkHost6.AsSlice()).network(24, 16).eq(f.Guest6.AsSlice()), ports)
		}
		return nil
	}
	if len(f.PublishedRanges) != 0 {
		if err := publish(f.PublishedRanges); err != nil {
			return err
		}
	} else {
		for _, p := range f.PublishedSingleTCP {
			if err := publish([]egress.PortRange{{p, p}}); err != nil {
				return err
			}
		}
	}
	b.emit(in().original().published(mark, f.PreservePublished).state(expr.CtStateBitESTABLISHED).accept())
	b.emit(nftExprs{}.iif("tap0").jump("denied"))
	return nil
}

func (b *namespaceLowerer) arp(a egress.ARPChainIR) {
	b.startTable(nftables.TableFamilyARP, egressdns.NFTTableName)
	// NF_ARP_IN is 0, not NF_INET_LOCAL_IN (1).
	b.filterChain("input", nftables.ChainHookRef(0), nftables.ChainPriorityFilter, nftables.ChainPolicyDrop)
	b.emit(nftExprs{}.meta(expr.MetaKeyIIFNAME).cmp(expr.CmpOpNeq, ifnameBytes("tap0")).accept())
	ops := b.values(nftables.TypeARPOp, be16(1), be16(2))
	b.emit(nftExprs{}.network(6, 2).lookup(ops, false).network(14, 4).eq(a.Guest4.AsSlice()).network(24, 4).eq(a.Gateway4.AsSlice()).accept())
}

func (b *namespaceLowerer) nat(nat namespaceNATIR) error {
	b.startTable(nftables.TableFamilyINet, vmmTableName)
	b.addChain(natChain(b.table, "prerouting", nftables.ChainHookPrerouting, nftables.ChainPriorityNATDest))
	for i := range nat.Prerouting {
		d := &nat.Prerouting[i]
		if err := d.validate(); err != nil {
			return fmt.Errorf("namespace prerouting rule %d: %w", i+1, err)
		}
		if d.TargetPort != 0 {
			b.emit(dnatExprs(d.InIf, d.Dest4, d.Protocol, d.SinglePort, netip.AddrPortFrom(d.TargetAddr, d.TargetPort)))
			continue
		}
		r := nftExprs{}.iif(d.InIf).nfproto(unix.NFPROTO_IPV4).network(16, 4).eq(d.Dest4.AsSlice()).l4proto(d.Protocol).transport(2, 2)
		r, err := b.ports(r, d.PublishedPorts)
		if err != nil {
			return err
		}
		b.emit(append(r, &expr.Immediate{Register: 1, Data: d.TargetAddr.AsSlice()},
			&expr.NAT{Type: expr.NATTypeDestNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1}))
	}
	b.addChain(natChain(b.table, "postrouting", nftables.ChainHookPostrouting, nftables.ChainPriorityNATSource))
	b.emit(append(nftExprs{}.nfproto(unix.NFPROTO_IPV4).oif("uplink"), &expr.Masq{}))
	return nil
}
