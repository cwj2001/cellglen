package egress

import (
	"fmt"
	"net/netip"
	"slices"
)

func prefix(p netip.Prefix) (netip.Prefix, error) {
	if !p.IsValid() || p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid numeric prefix")
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("mapped prefix crosses IPv4 family")
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

func address(a netip.Addr) (netip.Addr, error) {
	if !a.IsValid() || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("invalid numeric address")
	}
	return a.Unmap(), nil
}

func ports(in []PortRange) ([]PortRange, error) {
	out := slices.Clone(in)
	for _, p := range out {
		if p[0] == 0 || p[0] > p[1] {
			return nil, fmt.Errorf("invalid port interval")
		}
	}
	slices.SortFunc(out, func(a, b PortRange) int {
		if a[0] != b[0] {
			return int(a[0]) - int(b[0])
		}
		return int(a[1]) - int(b[1])
	})
	n := 0
	for _, p := range out {
		if n > 0 && uint32(p[0]) <= uint32(out[n-1][1])+1 {
			if p[1] > out[n-1][1] {
				out[n-1][1] = p[1]
			}
		} else {
			out[n] = p
			n++
		}
	}
	return out[:n], nil
}

func unionPorts(a, b []PortRange) []PortRange {
	out := make([]PortRange, 0, len(a)+len(b))
	out = append(out, a...)
	out = append(out, b...)
	out, _ = ports(out)
	return out
}

func intersectPorts(a, b []PortRange) []PortRange {
	var out []PortRange
	for i, j := 0, 0; i < len(a) && j < len(b); {
		lo, hi := max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
		if lo <= hi {
			out = append(out, PortRange{lo, hi})
		}
		if a[i][1] < b[j][1] {
			i++
		} else {
			j++
		}
	}
	return out
}

func minusPorts(a, b []PortRange) []PortRange {
	var out []PortRange
	for _, p := range a {
		lo, hi := uint32(p[0]), uint32(p[1])
		for _, q := range b {
			if uint32(q[1]) < lo {
				continue
			}
			if uint32(q[0]) > hi {
				break
			}
			if uint32(q[0]) > lo {
				out = append(out, PortRange{uint16(lo), q[0] - 1})
			}
			lo = max(lo, uint32(q[1])+1)
			if lo > hi {
				break
			}
		}
		if lo <= hi {
			out = append(out, PortRange{uint16(lo), uint16(hi)})
		}
	}
	return out
}

func child(p netip.Prefix, right bool) netip.Prefix {
	a := p.Addr().As16()
	offset := 0
	if p.Addr().Is4() {
		offset = 96
	}
	bit := p.Bits() + offset
	if right {
		a[bit/8] |= 1 << (7 - bit%8)
	}
	ip := netip.AddrFrom16(a)
	if p.Addr().Is4() {
		ip = ip.Unmap()
	}
	return netip.PrefixFrom(ip, p.Bits()+1)
}

func rightBit(p netip.Prefix, bit int) bool {
	a := p.Addr().As16()
	if p.Addr().Is4() {
		bit += 96
	}
	return a[bit/8]&(1<<(7-bit%8)) != 0
}

// prefixMinus returns disjoint maximal prefixes for a minus its descendant b.
func prefixMinus(a, b netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for a.Bits() < b.Bits() {
		right := rightBit(b, a.Bits())
		out = append(out, child(a, !right))
		a = child(a, right)
	}
	return out
}

type ruleTrie struct {
	ports    []PortRange
	children [2]*ruleTrie
}

func canonical(in []Rule, declaration bool) ([]Rule, error) {
	return canonicalRules(in, declaration, false)
}

// Resolver and storage pins retain exact address identities even when adjacent
// addresses have identical ports. They must not become CIDR declarations.
func canonicalEndpoints(in []Rule, declaration bool) ([]Rule, error) {
	return canonicalRules(in, declaration, true)
}

// canonicalRules builds a prefix trie separately for each family/transport.
// Inherited unions eliminate overlaps. Equivalent sibling leaves collapse for
// workload rules, making prefix/port splitting independent of input order.
func canonicalRules(in []Rule, declaration, pinned bool) ([]Rule, error) {
	limit := MaxExpansion
	if declaration {
		limit = MaxRules
	}
	if len(in) > limit {
		return nil, ErrExpansion
	}
	var roots [4]ruleTrie
	for _, r := range in {
		if r.Protocol != TCP && r.Protocol != UDP {
			return nil, fmt.Errorf("only tcp and udp are supported")
		}
		p, err := prefix(r.CIDR)
		if err != nil {
			return nil, err
		}
		if pinned && p.Bits() != p.Addr().BitLen() {
			return nil, fmt.Errorf("exact destination address required")
		}
		if len(r.Ports) > MaxExpansion {
			return nil, ErrExpansion
		}
		if len(r.Ports) == 0 || (declaration && len(r.Ports) > MaxPortRanges) {
			return nil, fmt.Errorf("explicit bounded ports required")
		}
		ps, err := ports(r.Ports)
		if err != nil {
			return nil, err
		}
		root := 0
		if p.Addr().Is6() {
			root += 2
		}
		if r.Protocol == UDP {
			root++
		}
		t := &roots[root]
		for bit := range p.Bits() {
			branch := 0
			if rightBit(p, bit) {
				branch = 1
			}
			if t.children[branch] == nil {
				t.children[branch] = &ruleTrie{}
			}
			t = t.children[branch]
		}
		t.ports = unionPorts(t.ports, ps)
	}
	var out []Rule
	weight := 0
	var walk func(*ruleTrie, netip.Prefix, Protocol, []PortRange) error
	walk = func(t *ruleTrie, p netip.Prefix, proto Protocol, inherited []PortRange) error {
		ps := inherited
		if t != nil && len(t.ports) > 0 {
			ps = unionPorts(inherited, t.ports)
		}
		start := len(out)
		if t == nil || (t.children[0] == nil && t.children[1] == nil) {
			if len(ps) > 0 {
				out = append(out, Rule{p, proto, ps})
				weight += 1 + len(ps)
			}
		} else {
			if err := walk(t.children[0], child(p, false), proto, ps); err != nil {
				return err
			}
			middle := len(out)
			if err := walk(t.children[1], child(p, true), proto, ps); err != nil {
				return err
			}
			if !pinned && middle == start+1 && len(out) == middle+1 && out[start].CIDR == child(p, false) && out[middle].CIDR == child(p, true) && slices.Equal(out[start].Ports, out[middle].Ports) {
				out[start].CIDR = p
				weight -= 1 + len(out[middle].Ports)
				out = out[:middle]
			}
		}
		if weight > MaxExpansion {
			return ErrExpansion
		}
		return nil
	}
	for i := range roots {
		p := netip.MustParsePrefix("0.0.0.0/0")
		if i >= 2 {
			p = netip.MustParsePrefix("::/0")
		}
		proto := TCP
		if i%2 == 1 {
			proto = UDP
		}
		if err := walk(&roots[i], p, proto, nil); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func intersect(a, b []Rule) ([]Rule, error) {
	var out []Rule
	for _, x := range a {
		for _, y := range b {
			if x.Protocol != y.Protocol || !x.CIDR.Overlaps(y.CIDR) {
				continue
			}
			ps := intersectPorts(x.Ports, y.Ports)
			if len(ps) == 0 {
				continue
			}
			p := x.CIDR
			if y.CIDR.Bits() > p.Bits() {
				p = y.CIDR
			}
			out = append(out, Rule{p, x.Protocol, ps})
			if len(out) > MaxExpansion {
				return nil, ErrExpansion
			}
		}
	}
	return canonical(out, false)
}

func subtract(a, b []Rule) ([]Rule, error) {
	current := a
	for _, y := range b {
		var next []Rule
		for _, x := range current {
			if x.Protocol != y.Protocol || !x.CIDR.Overlaps(y.CIDR) || len(intersectPorts(x.Ports, y.Ports)) == 0 {
				next = append(next, x)
				continue
			}
			p := x.CIDR
			if x.CIDR.Bits() < y.CIDR.Bits() {
				for _, q := range prefixMinus(x.CIDR, y.CIDR) {
					next = append(next, Rule{q, x.Protocol, x.Ports})
				}
				p = y.CIDR
			}
			if ps := minusPorts(x.Ports, y.Ports); len(ps) > 0 {
				next = append(next, Rule{p, x.Protocol, ps})
			}
		}
		if len(next) > MaxExpansion {
			return nil, ErrExpansion
		}
		current = next
	}
	return canonical(current, false)
}

func prefixRules(ps []netip.Prefix) []Rule {
	out := make([]Rule, 0, 2*len(ps))
	for _, p := range ps {
		for _, proto := range []Protocol{TCP, UDP} {
			out = append(out, Rule{p, proto, []PortRange{{1, 65535}}})
		}
	}
	return out
}

func all(ipv6 bool) []Rule {
	ps := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if ipv6 {
		ps = append(ps, netip.MustParsePrefix("::/0"))
	}
	return prefixRules(ps)
}

func appendRules(a, b []Rule) []Rule {
	out := make([]Rule, 0, len(a)+len(b))
	out = append(out, a...)
	return append(out, b...)
}
