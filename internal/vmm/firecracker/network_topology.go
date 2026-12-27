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
		SlotNetworks:    []netip.Prefix{netip.MustParsePrefix("172.30.0.0/30"), netip.MustParsePrefix("10.200.0.0/16")},
		ControlNetworks: slices.Clone(c.ControlCIDRs),
		Generation:      1, LogGroup: settings.Group, DenyEventsPerSecond: settings.DeniedEventsPerSecond,
		MaxDomainSetElements: c.MaxDomainSetElements,
		ConnLimit:            c.NetworkConnLimit,
	}
	if c.NetworkIPv6 != nil {
		t.Guest6, t.Gateway6, t.UplinkHost6, t.UplinkPeer6 = c.SlotIPv6(index)
		t.HostAddresses = append(t.HostAddresses, t.UplinkHost6)
		t.SlotNetworks = append(t.SlotNetworks, c.NetworkIPv6.GuestPrefix, c.NetworkIPv6.UplinkPrefix)
	}
	return t, nil
}

// ceilingProtectionInventory preserves the order and compaction of the
// declaration's historical protection inventory for stable ceiling digests.
// It must not merge slot reservations and control networks for enforcement.
func (c JailConfig) ceilingProtectionInventory(t egress.Topology) ([]netip.Prefix, []netip.Addr) {
	if len(c.Egress.Protected)+len(t.SlotNetworks)+len(t.ControlNetworks)+len(t.HostAddresses)+len(t.ControlAddresses)+4 > egress.MaxRules {
		ps := make([]netip.Prefix, 0, len(t.SlotNetworks)+len(t.ControlNetworks)+len(t.ControlAddresses))
		ps = append(ps, t.SlotNetworks...)
		ps = append(ps, t.ControlNetworks...)
		for _, a := range t.ControlAddresses {
			ps = append(ps, netip.PrefixFrom(a, a.BitLen()))
		}
		compacted := compactProtection(ps)
		var control []netip.Addr
		networks := compacted[:0]
		for _, p := range compacted {
			if p.IsSingleIP() && len(control) < egress.MaxRules {
				control = append(control, p.Addr())
			} else {
				networks = append(networks, p)
			}
		}
		return networks, control
	}
	if len(t.ControlNetworks) == 0 {
		return t.SlotNetworks, t.ControlAddresses
	}
	networks := make([]netip.Prefix, 0, len(t.SlotNetworks)+len(t.ControlNetworks))
	for _, p := range t.SlotNetworks {
		if p.Addr().Is4() {
			networks = append(networks, p)
		}
	}
	networks = append(networks, t.ControlNetworks...)
	for _, p := range t.SlotNetworks {
		if p.Addr().Is6() {
			networks = append(networks, p)
		}
	}
	return networks, t.ControlAddresses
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
	if c.AllowCredentialBroker != nil {
		result.AllowCredentialBroker = c.AllowCredentialBroker
	}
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
	networks, control := c.ceilingProtectionInventory(t)
	for _, p := range networks {
		add(p)
	}
	for _, addresses := range [][]netip.Addr{t.HostAddresses, control} {
		for _, a := range addresses {
			add(netip.PrefixFrom(a, a.BitLen()))
		}
	}
	add(netip.PrefixFrom(t.Gateway4, 32))
	if t.Gateway6.IsValid() {
		add(netip.PrefixFrom(t.Gateway6, 128))
	}
	return result.WithSlotIsolation(t)
}
