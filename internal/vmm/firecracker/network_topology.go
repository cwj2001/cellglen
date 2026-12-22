package firecracker

import (
	"net/netip"
	"slices"

	"github.com/cwj2001/cellglen/internal/egress"
)

func (c JailConfig) SlotIPv6(index int) (guest, gateway, host, peer netip.Addr) {
	if c.NetworkIPv6 == nil {
		return
	}
	g := c.NetworkIPv6.GuestPrefix.Addr().As16()
	g[6] = byte(index >> 8)
	g[7] = byte(index)
	g[15] = 1
	gateway = netip.AddrFrom16(g)
	g[15] = 2
	guest = netip.AddrFrom16(g)
	u := c.NetworkIPv6.UplinkPrefix.Addr().As16()
	u[14] = byte(index * 2 >> 8)
	u[15] = byte(index * 2)
	host = netip.AddrFrom16(u)
	u[15] |= 1
	peer = netip.AddrFrom16(u)
	return
}

// NetworkTopology derives the same protections for policy admission, custody
// verification and the privileged compiler. Only the helper allocates a UID.
func (c JailConfig) NetworkTopology(index int, hosts []netip.Addr) (egress.Topology, error) {
	control, err := c.ControlInventory()
	if err != nil {
		return egress.Topology{}, err
	}
	_, host, _, err := slotVethAddresses(index)
	if err != nil {
		return egress.Topology{}, err
	}
	settings := c.AuditSettings()
	t := egress.Topology{
		Guest4: netip.MustParseAddr("172.30.0.2"), Gateway4: netip.MustParseAddr(GuestHostAlias),
		HostAddresses: append(slices.Clip(hosts), host), ControlAddresses: control,
		SlotNetworks: append([]netip.Prefix{netip.MustParsePrefix("172.30.0.0/30"), netip.MustParsePrefix("10.200.0.0/16")}, c.ControlCIDRs...),
		Generation:   1, LogGroup: settings.Group, DenyEventsPerSecond: settings.DeniedEventsPerSecond,
	}
	if c.NetworkIPv6 != nil {
		t.Guest6, t.Gateway6, t.UplinkHost6, t.UplinkPeer6 = c.SlotIPv6(index)
		t.HostAddresses = append(t.HostAddresses, t.UplinkHost6)
		t.SlotNetworks = append(t.SlotNetworks, c.NetworkIPv6.GuestPrefix, c.NetworkIPv6.UplinkPrefix)
	}
	// Preserve the identity of older, compacted ceilings. Correctness no
	// longer depends on finding any covered or adjacent prefixes.
	if len(c.Egress.Protected)+len(t.SlotNetworks)+len(t.HostAddresses)+len(control)+4 > egress.MaxRules {
		for _, a := range control {
			t.SlotNetworks = append(t.SlotNetworks, netip.PrefixFrom(a, a.BitLen()))
		}
		compacted := compactProtection(t.SlotNetworks)
		t.ControlAddresses, t.SlotNetworks = control[:0], compacted[:0]
		for _, p := range compacted {
			if p.IsSingleIP() && len(t.ControlAddresses) < egress.MaxRules {
				t.ControlAddresses = append(t.ControlAddresses, p.Addr())
			} else {
				t.SlotNetworks = append(t.SlotNetworks, p)
			}
		}
	}
	return t, nil
}

func compactProtection(prefixes []netip.Prefix) []netip.Prefix {
	slices.SortFunc(prefixes, netip.Prefix.Compare)
	out := prefixes[:0]
outer:
	for _, p := range prefixes {
		for len(out) > 0 {
			last := out[len(out)-1]
			if last.Contains(p.Addr()) {
				continue outer
			}
			if last.Bits() != p.Bits() || p.Bits() <= 1 {
				break
			}
			parent := netip.PrefixFrom(last.Addr(), last.Bits()-1).Masked()
			if !parent.Contains(p.Addr()) {
				break
			}
			out = out[:len(out)-1]
			p = parent
		}
		out = append(out, p)
	}
	return out
}

// BoundCeiling omits redundant addresses so adding a private slot does not
// change the node-wide identity of the ceiling.
func (c JailConfig) BoundCeiling(t egress.Topology) egress.Ceiling {
	result := c.Egress
	result.Protected = slices.Clip(result.Protected)
	guards := append(egress.ProtectedPrefixes(), result.Protected...)
	add := func(p netip.Prefix) {
		for _, q := range guards {
			if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
				return
			}
		}
		result.Protected = append(result.Protected, p)
		guards = append(guards, p)
	}
	for _, p := range t.SlotNetworks {
		add(p)
	}
	for _, addresses := range [][]netip.Addr{t.HostAddresses, t.ControlAddresses} {
		for _, a := range addresses {
			add(netip.PrefixFrom(a, a.BitLen()))
		}
	}
	add(netip.PrefixFrom(t.Gateway4, 32))
	if t.Gateway6.IsValid() {
		add(netip.PrefixFrom(t.Gateway6, 128))
	}
	return result
}
