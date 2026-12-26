package helperpolicy

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// VerifyTransition binds both decoded policies to the helper's observed
// digests using one host inventory. A change in host topology, an unrelated
// policy file or a lost grant cannot be explained away as a control update.
func VerifyTransition(old, next firecracker.JailConfig, hosts []netip.Addr, saved, current string) bool {
	if requiresDrain(old, next) {
		return false
	}
	before, err := old.NetworkTopology(1, hosts)
	if err != nil {
		return false
	}
	after, err := next.NetworkTopology(1, hosts)
	if err != nil {
		return false
	}
	previous, grants, err := egress.InspectCeiling(old.BoundCeiling(before))
	if err != nil || previous != saved {
		return false
	}
	proposed, expanded, err := egress.InspectCeiling(next.BoundCeiling(after))
	if err != nil || proposed != current || !rulesCover(expanded, grants) {
		return false
	}
	// The host control filter also covers infrastructure and explicit
	// protected exceptions, independently of the namespace ruleset.
	controls := func(c firecracker.JailConfig) []netip.Prefix {
		ps := slices.Clip(c.ControlCIDRs)
		for _, a := range c.ControlAddresses {
			ps = append(ps, netip.PrefixFrom(a, a.BitLen()))
		}
		return ps
	}
	prior := controls(old)
	slices.SortFunc(prior, netip.Prefix.Compare)
	for _, p := range controls(next) {
		for _, rules := range [][]egress.Rule{old.Egress.Infrastructure, old.Egress.ProtectedAllow} {
			for _, r := range rules {
				if !p.Overlaps(r.CIDR) {
					continue
				}
				overlap := p
				if r.CIDR.Bits() > p.Bits() {
					overlap = r.CIDR
				}
				if !prefixCovered(overlap, prior) {
					return false
				}
			}
		}
	}
	return true
}

// Compare normalized declarations, keeping each grant surface independent. A
// wider workload rule cannot compensate for a lost resolver pin, protected
// exception, trusted infrastructure grant or credential route.
func ceilingCovers(proposed, old egress.Ceiling) bool {
	if proposed.Version != old.Version || old.IPv6.Enabled && !proposed.IPv6.Enabled ||
		!includes(proposed.DNSServers, old.DNSServers) ||
		proposed.AllowCredentialBroker != nil && !*proposed.AllowCredentialBroker && !includes(proposed.CredentialRoutes, old.CredentialRoutes) ||
		!rulesCover(proposed.ProtectedAllow, old.ProtectedAllow) ||
		!rulesCover(proposed.Infrastructure, old.Infrastructure) ||
		!protectionWithin(proposed.Protected, old.Protected) {
		return false
	}
	switch old.Mode {
	case egress.Deny:
		return true
	case egress.Allowlist:
		return proposed.Mode == egress.Allow || proposed.Mode == egress.Allowlist &&
			rulesCover(proposed.Rules, old.Rules) && domainsCover(proposed.Domains, old.Domains)
	case egress.Allow:
		return proposed.Mode == egress.Allow
	default:
		return false
	}
}

func includes[T comparable](proposed, old []T) bool {
	for _, v := range old {
		if !slices.Contains(proposed, v) {
			return false
		}
	}
	return true
}

// The decoder emits disjoint ranges ordered by family, protocol and then
// address. Treat neighboring ranges as a union, but require the necessary
// ports on every address in the old range.
func rulesCover(proposed, old []egress.Rule) bool {
	group := func(r egress.Rule) int {
		var n int
		if r.CIDR.Addr().Is6() {
			n += 2
		}
		if r.Protocol == egress.UDP {
			n++
		}
		return n
	}
	i := 0
	for _, want := range old {
		n := group(want)
		cursor, last := want.CIDR.Addr(), prefixLast(want.CIDR)
		for {
			if i == len(proposed) {
				return false
			}
			have := proposed[i]
			g := group(have)
			contains := have.CIDR.Contains(cursor)
			if g < n || g == n && have.CIDR.Addr().Less(cursor) && !contains {
				i++
				continue
			}
			if g != n || !contains || !portsCover(have.Ports, want.Ports) {
				return false
			}
			if have.CIDR.Contains(last) {
				break
			}
			cursor = prefixLast(have.CIDR).Next()
			i++
		}
	}
	return true
}

func domainsCover(proposed, old []egress.DomainRule) bool {
	if slices.EqualFunc(proposed, old, func(a, b egress.DomainRule) bool {
		return a.Domain == b.Domain && a.Protocol == b.Protocol && slices.Equal(a.Ports, b.Ports)
	}) {
		return true
	}
	var ports []egress.PortRange
	for _, want := range old {
		ports = ports[:0]
		for _, have := range proposed {
			if have.Protocol == want.Protocol && (have.Domain == want.Domain ||
				strings.HasPrefix(have.Domain, "*.") && strings.HasSuffix(strings.TrimPrefix(want.Domain, "*."), have.Domain[1:])) {
				ports = append(ports, have.Ports...)
			}
		}
		slices.SortFunc(ports, func(a, b egress.PortRange) int { return int(a[0]) - int(b[0]) })
		if !portsCover(ports, want.Ports) {
			return false
		}
	}
	return true
}

// Both inputs are ordered by start port; candidate intervals may overlap.
func portsCover(proposed, old []egress.PortRange) bool {
	i := 0
	for _, want := range old {
		port := int(want[0])
		for {
			if i == len(proposed) || int(proposed[i][0]) > port {
				return false
			}
			end := int(proposed[i][1])
			if end >= int(want[1]) {
				break
			}
			port = max(port, end+1)
			i++
		}
	}
	return true
}

// Protected destinations are exclusions, so the proposed coverage must be a
// subset of the old coverage, including the always-protected prefixes.
func protectionWithin(proposed, old []netip.Prefix) bool {
	if len(proposed) == 0 || slices.Equal(proposed, old) {
		return true
	}
	previous := append(egress.ProtectedPrefixes(), old...)
	slices.SortFunc(previous, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	for _, guard := range proposed {
		if !prefixCovered(guard, previous) {
			return false
		}
	}
	return true
}

func prefixCovered(guard netip.Prefix, previous []netip.Prefix) bool {
	cursor, last := guard.Addr(), prefixLast(guard)
	for _, p := range previous {
		if cursor.Less(p.Addr()) {
			break
		}
		if p.Contains(cursor) {
			if p.Contains(last) {
				return true
			}
			cursor = prefixLast(p).Next()
		}
	}
	return false
}

func prefixLast(prefix netip.Prefix) netip.Addr {
	addr := prefix.Addr()
	last := addr.As16()
	for bits, i := addr.BitLen()-prefix.Bits(), len(last)-1; bits > 0; bits, i = bits-8, i-1 {
		last[i] |= byte(1<<min(bits, 8) - 1)
	}
	end := netip.AddrFrom16(last)
	if addr.Is4() {
		return end.Unmap()
	}
	return end
}
