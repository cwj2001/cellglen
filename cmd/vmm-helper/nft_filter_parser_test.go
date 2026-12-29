package main

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// Only called with the protocol captured by the anchored tcp|udp grammar.
func transportProtocol(name string) byte {
	if name == "tcp" {
		return unix.IPPROTO_TCP
	}
	return unix.IPPROTO_UDP
}

func (p *namespaceParser) allow(seen map[uint32]bool) (destination netip.Prefix) {
	m := p.match(allowLine)
	if m == nil {
		return
	}
	rawMark, _ := strconv.ParseUint(m[6][2:], 16, 32) // The regexp checks the complete mark.
	mark := uint32(rawMark)
	number := mark & 0xffff
	if number == 0 || number == 65535 || seen[number] || mark>>16 != p.generation ||
		m[3] != m[4] || m[7] != fmt.Sprintf("cg1:%d:%d", p.generation, number) || p.positive(m[8], 65535) != uint32(p.group) {
		p.fail("inconsistent allow rule protocol, mark or audit identity")
		return
	}
	seen[number] = true
	ipv6 := m[1] == "ip6"
	r := nftExprs{}.original()
	if ipv6 {
		r = r.nfproto(unix.NFPROTO_IPV6)
	} else {
		r = r.nfproto(unix.NFPROTO_IPV4)
	}
	if name, named := strings.CutPrefix(m[2], "@"); named {
		set := p.domains[name]
		if set == nil || (set.KeyType == nftables.TypeIP6Addr) != ipv6 {
			p.fail("unknown or incompatible domain set reference")
			return
		}
		delete(p.domains, name)
		if ipv6 {
			r = r.network(24, 16)
		} else {
			r = r.network(16, 4)
		}
		r = r.lookup(set, false)
	} else {
		prefix, err := netip.ParsePrefix(m[2])
		if err != nil || prefix.Addr().Is6() != ipv6 || prefix.Addr().Is4In6() || prefix != prefix.Masked() {
			p.fail("invalid allow destination")
			return
		}
		destination = prefix
		r = r.destination(prefix)
	}
	r = r.l4proto(transportProtocol(m[3])).transport(2, 2)
	r = p.ports(r, m[5])
	p.emit(r.setMark(mark).counter("allowed_flows").log(m[7], p.group).accept())
	return destination
}

func (p *namespaceParser) ports(r nftExprs, text string) nftExprs {
	text = strings.TrimSuffix(strings.TrimPrefix(text, "{ "), " }")
	var ports []egress.PortRange
	interval := false
	for item := range strings.SplitSeq(text, ", ") {
		start, end, isRange := strings.Cut(item, "-")
		lo := uint16(p.positive(start, 65535))
		hi := lo
		if isRange {
			hi = uint16(p.positive(end, 65535))
			interval = true
		}
		if p.err != nil || hi < lo || (isRange && hi == lo) || (len(ports) > 0 && ports[len(ports)-1][1] >= lo) {
			p.fail("invalid port selection")
			return nil
		}
		ports = append(ports, egress.PortRange{lo, hi})
	}
	if len(ports) == 1 {
		if !interval {
			return r.eq(be16(ports[0][0]))
		}
		return r.cmp(expr.CmpOpGte, be16(ports[0][0])).cmp(expr.CmpOpLte, be16(ports[0][1]))
	}
	if !interval {
		elems := make([]nftables.SetElement, len(ports))
		for i, port := range ports {
			elems[i].Key = be16(port[0])
		}
		return r.lookup(p.anonymous(nftables.TypeInetService, false, elems), false)
	}
	// nft intervals are half-open. Start outside the set at zero, coalesce
	// adjacent runs and leave the final run open if it reaches uint16 max.
	elems := make([]nftables.SetElement, 0, 2*len(ports)+1)
	elems = append(elems, nftables.SetElement{Key: be16(0), IntervalEnd: true})
	for i, port := range ports {
		if i == 0 || ports[i-1][1]+1 != port[0] {
			elems = append(elems, nftables.SetElement{Key: be16(port[0])})
		}
		if port[1] != 65535 && (i+1 == len(ports) || port[1]+1 != ports[i+1][0]) {
			elems = append(elems, nftables.SetElement{Key: be16(port[1] + 1), IntervalEnd: true})
		}
	}
	return r.lookup(p.anonymous(nftables.TypeInetService, true, elems), false)
}

func (p *namespaceParser) filterHooks() {
	if p.err != nil {
		return
	}
	const tap = `iifname "tap0" `
	const outbound = tap + `oifname "uplink" `
	const inbound = `iifname "uplink" oifname "tap0" `
	out := func() nftExprs { return nftExprs{}.iif("tap0").oif("uplink") }
	in := func() nftExprs { return nftExprs{}.iif("uplink").oif("tap0") }
	mark := p.generation << 16
	p.filterChain("prerouting", nftables.ChainHookPrerouting, nftables.ChainPriorityMangle, nftables.ChainPolicyAccept)
	p.rule("ct status expected jump denied", nftExprs{}.ct(expr.CtKeySTATUS).mask(native32(1)).cmp(expr.CmpOpNeq, native32(0)).jump("denied"))
	if p.guest6.IsValid() {
		p.rule(tap+"jump neighbor", nftExprs{}.iif("tap0").jump("neighbor"))
	}
	p.rule(tap+"jump guest", nftExprs{}.iif("tap0").jump("guest"))
	p.expect("}")

	p.filterChain("input", nftables.ChainHookInput, nftables.ChainPriorityFilter, nftables.ChainPolicyDrop)
	if p.guest6.IsValid() {
		p.rule(tap+"jump neighbor", nftExprs{}.iif("tap0").jump("neighbor"))
		p.rule(`iifname "uplink" jump uplink_neighbor`, nftExprs{}.iif("uplink").jump("uplink_neighbor"))
	}
	p.rule(tap+p.originalMatch(), nftExprs{}.iif("tap0").originalGeneration(mark).accept())
	p.rule(tap+"jump denied", nftExprs{}.iif("tap0").jump("denied"))
	p.rule(`iifname "lo" accept`, nftExprs{}.iif("lo").accept())
	p.expect("}")

	p.filterChain("forward", nftables.ChainHookForward, nftables.ChainPriorityFilter, nftables.ChainPolicyDrop)
	p.rule("ct state { invalid, untracked } drop", p.invalidState().verdict(expr.VerdictDrop))
	p.rule(outbound+p.originalMatch(), out().originalGeneration(mark).accept())
	p.rule(outbound+"ct direction reply "+p.publishedMatch()+" ct state established accept",
		out().reply().published(mark, p.preserve).state(expr.CtStateBitESTABLISHED).accept())
	p.rule(inbound+"ct direction reply "+p.generationMatch()+" ct state established accept",
		in().reply().generation(mark).state(expr.CtStateBitESTABLISHED).accept())
	related := func() nftExprs { return in().generation(mark).state(expr.CtStateBitRELATED) }
	icmp := p.values(nftables.TypeICMPType, []byte{3}, []byte{11}, []byte{12})
	p.rule(inbound+p.generationMatch()+" ct state related ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept",
		related().nfproto(unix.NFPROTO_IPV4).network(9, 1).eq([]byte{unix.IPPROTO_ICMP}).transport(0, 1).lookup(icmp, false).accept())
	if p.guest6.IsValid() {
		icmp6 := p.values(nftables.TypeICMP6Type, []byte{1}, []byte{2}, []byte{3}, []byte{4})
		p.rule(inbound+p.generationMatch()+" ct state related meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept",
			related().l4proto(unix.IPPROTO_ICMPV6).transport(0, 1).lookup(icmp6, false).accept())
	}
	for strings.HasPrefix(p.peek(), inbound+"ip daddr ") {
		m := p.match(publishedLine)
		if m == nil {
			return
		}
		p.published = append(p.published, m[2])
		if m[1] != p.guest4.String() || m[3] != fmt.Sprintf("0x%08x", mark|65535) {
			p.fail("inconsistent published address or mark")
			return
		}
		publish := func(r nftExprs) nftExprs {
			r = r.original().state(expr.CtStateBitNEW).l4proto(unix.IPPROTO_TCP).transport(2, 2)
			return p.ports(r, m[2]).setMark(mark | 65535).accept()
		}
		p.emit(publish(in().nfproto(unix.NFPROTO_IPV4).network(16, 4).eq(p.guest4.AsSlice())))
		if p.guest6.IsValid() {
			p.rule(fmt.Sprintf(inbound+"ip6 saddr %s ip6 daddr %s ct direction original ct state new tcp dport %s ct mark set %s accept", p.uplink6, p.guest6, m[2], m[3]),
				publish(in().nfproto(unix.NFPROTO_IPV6).network(8, 16).eq(p.uplink6.AsSlice()).network(24, 16).eq(p.guest6.AsSlice())))
		}
	}
	p.rule(inbound+"ct direction original "+p.publishedMatch()+" ct state established accept",
		in().original().published(mark, p.preserve).state(expr.CtStateBitESTABLISHED).accept())
	p.rule(tap+"jump denied", nftExprs{}.iif("tap0").jump("denied"))
	p.expect("}")
}

func (p *namespaceParser) arp() {
	p.startTable(nftables.TableFamilyARP, egressdns.NFTTableName)
	// NF_ARP_IN is 0, not NF_INET_LOCAL_IN (1).
	p.filterChain("input", nftables.ChainHookRef(0), nftables.ChainPriorityFilter, nftables.ChainPolicyDrop)
	p.rule(`iifname != "tap0" accept`, nftExprs{}.meta(expr.MetaKeyIIFNAME).cmp(expr.CmpOpNeq, ifnameBytes("tap0")).accept())
	m := p.match(arpLine)
	if m == nil {
		return
	}
	if m[1] != p.guest4.String() {
		p.fail("inconsistent ARP source")
	}
	gateway := p.addr(m[2], false)
	for _, dest := range p.connLimitExemptions {
		if dest != netip.PrefixFrom(gateway, 32) &&
			(!p.gateway6.IsValid() || dest != netip.PrefixFrom(p.gateway6, 128)) {
			p.fail("connection limit bypass for a non-gateway destination")
		}
	}
	ops := p.values(nftables.TypeARPOp, be16(1), be16(2))
	p.emit(nftExprs{}.network(6, 2).lookup(ops, false).network(14, 4).eq(p.guest4.AsSlice()).network(24, 4).eq(gateway.AsSlice()).accept())
	p.expect("}")
	p.expect("}")
}

func (p *namespaceParser) nat() {
	p.startTable(nftables.TableFamilyINet, vmmTableName)
	p.expect("chain prerouting { type nat hook prerouting priority dstnat; policy accept;")
	p.chain = natChain(p.table, "prerouting", nftables.ChainHookPrerouting, nftables.ChainPriorityNATDest)
	p.spec.chains = append(p.spec.chains, p.chain)
	for strings.HasPrefix(p.peek(), "iifname ") {
		m := p.match(dnatLine)
		if m == nil {
			return
		}
		dest := p.addr(m[2], false)
		if m[1] == "uplink" {
			if m[3] != "tcp" || len(p.published) == 0 || p.published[0] != m[4] {
				p.fail("DNAT publication does not match forward rule")
				return
			}
			p.published = p.published[1:]
			if m[5] == p.guest4.String() {
				r := nftExprs{}.iif("uplink").nfproto(unix.NFPROTO_IPV4).network(16, 4).eq(dest.AsSlice()).
					l4proto(unix.IPPROTO_TCP).transport(2, 2)
				r = p.ports(r, m[4])
				p.emit(append(r, &expr.Immediate{Register: 1, Data: p.guest4.AsSlice()},
					&expr.NAT{Type: expr.NATTypeDestNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1}))
				continue
			}
			if m[5] != p.guest4.String()+":"+m[4] {
				p.fail("invalid published DNAT target")
				return
			}
		}
		port := uint16(p.positive(m[4], 65535))
		target, err := netip.ParseAddrPort(m[5])
		if err != nil || !target.Addr().Is4() || target.Port() == 0 {
			p.fail("invalid DNAT target")
			return
		}
		p.emit(dnatExprs(m[1], dest, transportProtocol(m[3]), port, target))
	}
	if len(p.published) != 0 {
		p.fail("missing published DNAT")
	}
	p.expect("}")
	p.expect(`chain postrouting { type nat hook postrouting priority srcnat; policy accept; meta nfproto ipv4 oifname "uplink" masquerade; }`)
	p.chain = natChain(p.table, "postrouting", nftables.ChainHookPostrouting, nftables.ChainPriorityNATSource)
	p.spec.chains = append(p.spec.chains, p.chain)
	p.emit(append(nftExprs{}.nfproto(unix.NFPROTO_IPV4).oif("uplink"), &expr.Masq{}))
	p.expect("}")
}
