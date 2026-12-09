package egress

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
)

func TestPortIntervals(t *testing.T) {
	got, err := ports([]PortRange{{65535, 65535}, {2, 4}, {1, 1}, {4, 5}, {9, 9}})
	if err != nil || !slices.Equal(got, []PortRange{{1, 5}, {9, 9}, {65535, 65535}}) {
		t.Fatalf("union=%v %v", got, err)
	}
	for _, p := range []PortRange{{0, 1}, {2, 1}} {
		if _, err := ports([]PortRange{p}); err == nil {
			t.Fatal("invalid interval")
		}
	}
	if got := minusPorts([]PortRange{{1, 65535}}, []PortRange{{1, 1}, {65535, 65535}}); !slices.Equal(got, []PortRange{{2, 65534}}) {
		t.Fatal(got)
	}
	if got := minusPorts([]PortRange{{1, 65535}}, []PortRange{{1, 65535}}); len(got) > 0 {
		t.Fatal(got)
	}
	if got := intersectPorts([]PortRange{{1, 3}, {7, 9}}, []PortRange{{2, 8}}); !slices.Equal(got, []PortRange{{2, 3}, {7, 8}}) {
		t.Fatal(got)
	}
}

func TestCanonicalEquivalentDecompositions(t *testing.T) {
	cases := [][]Rule{
		{rule("203.0.113.0/24", TCP, PortRange{1, 65535})},
		{rule("203.0.113.0/25", TCP, PortRange{1, 32767}, PortRange{32768, 65535}), rule("203.0.113.128/25", TCP, PortRange{1, 65535})},
		{rule("203.0.113.0/24", TCP, PortRange{1, 100}), rule("203.0.113.0/24", TCP, PortRange{101, 65535}), rule("203.0.113.4/32", TCP, PortRange{443, 443})},
		{rule("::ffff:203.0.113.99/120", TCP, PortRange{1, 65535})},
	}
	want, err := canonical(cases[0], true)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range cases {
		got, err := canonical(in, true)
		if err != nil || !same(got, want) {
			t.Fatalf("decomposition=%v %v", got, err)
		}
		slices.Reverse(in)
		reversed, err := canonical(in, true)
		if err != nil || !same(got, reversed) {
			t.Fatal("input order changed identity")
		}
	}
	// An enclosing prefix must not erase a descendant's additional ports.
	got, err := canonical([]Rule{rule("203.0.113.0/24", TCP, PortRange{443, 443}), rule("203.0.113.0/25", TCP, PortRange{8443, 8443})}, true)
	if err != nil || !permits(got, "203.0.113.1", TCP, 8443) || permits(got, "203.0.113.129", TCP, 8443) {
		t.Fatalf("prefix overlay=%v %v", got, err)
	}
}

func TestAlgebraAgainstFiniteOracle(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261110, 1))
	for _, base := range []netip.Prefix{netip.MustParsePrefix("203.0.113.0/29"), netip.MustParsePrefix("2001:db8::/125")} {
		for iteration := range 256 {
			generate := func() []Rule {
				var rs []Rule
				for range 1 + rng.IntN(8) {
					p := base
					for range rng.IntN(4) {
						p = child(p, rng.IntN(2) == 1)
					}
					lo := uint16(1 + rng.IntN(8))
					hi := uint16(int(lo) + rng.IntN(9-int(lo)))
					proto := TCP
					if rng.IntN(2) == 1 {
						proto = UDP
					}
					rs = append(rs, Rule{p, proto, []PortRange{{lo, hi}}})
				}
				return rs
			}
			rawA, rawB := generate(), generate()
			a, err := canonical(rawA, true)
			if err != nil {
				t.Fatal(err)
			}
			b, err := canonical(rawB, true)
			if err != nil {
				t.Fatal(err)
			}
			both, err := intersect(a, b)
			if err != nil {
				t.Fatal(err)
			}
			difference, err := subtract(a, b)
			if err != nil {
				t.Fatal(err)
			}
			union, err := canonical(appendRules(a, b), false)
			if err != nil {
				t.Fatal(err)
			}
			reversed := slices.Clone(rawA)
			slices.Reverse(reversed)
			again, err := canonical(reversed, true)
			if err != nil || !same(a, again) {
				t.Fatal("noncanonical permutation")
			}
			for ip, n := base.Addr(), 0; n < 8; ip, n = ip.Next(), n+1 {
				for _, proto := range []Protocol{TCP, UDP} {
					for port := uint16(1); port <= 8; port++ {
						x, y := permits(rawA, ip.String(), proto, port), permits(rawB, ip.String(), proto, port)
						checks := []struct {
							rules []Rule
							want  bool
						}{{a, x}, {b, y}, {both, x && y}, {difference, x && !y}, {union, x || y}}
						for _, check := range checks {
							if permits(check.rules, ip.String(), proto, port) != check.want {
								t.Fatalf("iteration %d %s %s:%d oracle mismatch", iteration, ip, proto, port)
							}
						}
					}
				}
			}
			if rest, err := subtract(a, a); err != nil || len(rest) > 0 {
				t.Fatalf("A minus A: %v %v", rest, err)
			}
			if again, err := canonical(a, false); err != nil || !same(a, again) {
				t.Fatal("normalization not idempotent")
			}
		}
	}
}

func TestExpansionIsRefusedNotTruncated(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 43))
	c := ceiling(Allow)
	c.IPv6.Enabled = true
	r := Request{Internet: new(true)}
	for range MaxRules {
		var a [16]byte
		a[0] = 0x20
		a[1] = 0x01
		a[2] = 0x0d
		a[3] = 0xb8
		for i := 4; i < 16; i++ {
			a[i] = byte(rng.Uint32())
		}
		r.DenyOut = append(r.DenyOut, netip.PrefixFrom(netip.AddrFrom16(a), 128))
	}
	if _, err := Resolve(c, r); !errors.Is(err, ErrExpansion) {
		t.Fatalf("expansion must refuse: %v", err)
	}
	// One prefix with an excessive number of terms is bounded too.
	rrule := rule("203.0.113.0/24", TCP)
	for i := range MaxExpansion + 1 {
		rrule.Ports = append(rrule.Ports, PortRange{uint16(i%65535 + 1), uint16(i%65535 + 1)})
	}
	if _, err := canonical([]Rule{rrule}, false); !errors.Is(err, ErrExpansion) {
		t.Fatal(err)
	}
}

func TestPrefixSubtractionCoversExactly(t *testing.T) {
	for _, family := range []string{"203.0.113.0/24", "2001:db8::/120"} {
		whole := netip.MustParsePrefix(family)
		for offset := range 256 {
			target := whole.Addr()
			for range offset {
				target = target.Next()
			}
			removed := netip.PrefixFrom(target, target.BitLen())
			rest := prefixMinus(whole, removed)
			for ip, n := whole.Addr(), 0; n < 256; ip, n = ip.Next(), n+1 {
				count := 0
				for _, p := range rest {
					if p.Contains(ip) {
						count++
					}
				}
				want := 1
				if ip == target {
					want = 0
				}
				if count != want {
					t.Fatal(fmt.Sprintf("%s minus %s contains %s %d times", whole, removed, ip, count))
				}
			}
		}
	}
}
