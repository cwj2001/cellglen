package helperpolicy

import (
	"net/netip"
	"slices"
	"testing"
)

func TestControlIntervals(t *testing.T) {
	var prefixes []netip.Prefix
	for _, cidr := range []string{"198.51.100.0/25", "198.51.100.0/26", "198.51.100.120/32", "198.51.100.128/25", "198.51.101.0/32", "203.0.113.1/32", "255.255.255.255/32", "2001:db8:1::/64", "2001:db8:1::10/128", "2001:db8:2::1/128"} {
		prefixes = append(prefixes, netip.MustParsePrefix(cidr))
	}
	slices.SortFunc(prefixes, netip.Prefix.Compare)
	for _, test := range []struct {
		ipv4       bool
		boundaries []string
	}{
		{true, []string{"0.0.0.0", "198.51.100.0", "198.51.101.1", "203.0.113.1", "203.0.113.2", "255.255.255.255"}},
		{false, []string{"::", "2001:db8:1::", "2001:db8:1:1::", "2001:db8:2::1", "2001:db8:2::2"}},
	} {
		got := controlIntervals(prefixes, test.ipv4)
		if len(got) != len(test.boundaries) {
			t.Fatalf("wrong number of interval boundaries: %+v", got)
		}
		for i, element := range got {
			addr, ok := netip.AddrFromSlice(element.Key)
			if !ok || addr.String() != test.boundaries[i] || element.IntervalEnd != (i%2 == 0) {
				t.Fatalf("boundary %d: %v, end=%t; want %s", i, addr, element.IntervalEnd, test.boundaries[i])
			}
		}
	}
	if got := controlIntervals(prefixes[:1], false); len(got) != 0 {
		t.Fatal("installed an IPv6 set for IPv4-only controls")
	}
}
