package egress

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func slotIsolationFixture() (Ceiling, Topology) {
	c := ceiling(Allowlist)
	c.IPv6.Enabled = true
	c.ProtectedAllow = []Rule{
		rule("10.0.0.0/8", TCP, PortRange{8080, 8080}),
		rule("172.16.0.0/12", TCP, PortRange{8080, 8080}),
		rule("fd00::/8", TCP, PortRange{8080, 8080}),
		rule("fe80::/10", TCP, PortRange{8080, 8080}),
	}
	top := topology()
	// Keep both gateways outside the slot prefixes so neither can be protected
	// merely as a side effect of the network exclusion.
	top.Gateway4 = netip.MustParseAddr("172.31.10.1")
	top.Gateway6 = netip.MustParseAddr("fe80::1")
	top.Guest6 = netip.MustParseAddr("fd00:100:0:1::2")
	top.UplinkHost6 = netip.MustParseAddr("fd00:200::2")
	top.UplinkPeer6 = netip.MustParseAddr("fd00:200::3")
	top.SlotNetworks = append(top.SlotNetworks, netip.MustParsePrefix("fd00:100::/48"), netip.MustParsePrefix("fd00:200::/112"))
	return c, top
}

func TestTopologySlotIsolationOverridesNumericExceptions(t *testing.T) {
	c, top := slotIsolationFixture()
	c.Infrastructure = []Rule{rule("172.31.10.1/32", TCP, PortRange{8443, 8443})}
	request := Request{Internet: new(true), Infrastructure: c.Infrastructure}
	bound := c.WithSlotIsolation(top)
	captured := resolved(t, bound, request)
	for _, addr := range []string{"10.200.255.255", "172.30.0.3", "172.31.10.1", "fd00:100:0:2::2", "fd00:200::3", "fe80::1"} {
		if permits(captured.Effective, addr, TCP, 8080) {
			t.Errorf("protectedAllow made slot destination %s reachable", addr)
		}
		pin := netip.MustParseAddr(addr)
		if _, err := Resolve(bound, Request{AllowOut: []netip.Prefix{netip.PrefixFrom(pin, pin.BitLen())}}); !errors.Is(err, ErrNotPermitted) {
			t.Errorf("slot-only request for %s: %v", addr, err)
		}
	}
	for _, addr := range []string{"10.20.30.40", "10.201.0.0", "172.30.0.4", "172.31.10.2", "fd00:300::1", "fe80::2"} {
		if !permits(captured.Effective, addr, TCP, 8080) || permits(captured.Effective, addr, TCP, 8081) {
			t.Errorf("lost or broadened protectedAllow at %s", addr)
		}
	}
	plan := compiled(t, c, captured, top)
	if !strings.Contains(plan.NamespaceNFT, "ip daddr 172.31.10.1/32 meta l4proto tcp tcp dport { 8443 }") || plan.Rules[1].Class != "infrastructure" {
		t.Fatal("slot exclusion blocked the explicit infrastructure grant")
	}

	// Legacy numeric captures can carry these destinations even under the same
	// operator declaration. Do not silently narrow them or attest their rules.
	legacy := resolved(t, c, request)
	if err := CheckRestore(bound, legacy); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("restore accepted a legacy slot grant: %v", err)
	}
	if _, err := Compile(c, legacy, top); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("compile accepted a legacy slot grant: %v", err)
	}
	if _, err := Reconstruct(legacy, top); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("custody accepted a legacy slot grant: %v", err)
	}
	if rebuilt, err := Reconstruct(captured, top); err != nil || rebuilt.Digest != plan.Digest {
		t.Fatalf("safe projection could not be reconstructed: %v", err)
	}
}

func TestTopologySlotIsolationRejectsResolverPins(t *testing.T) {
	base, top := slotIsolationFixture()
	for _, addr := range []string{"10.200.0.53", "172.31.10.1", "fd00:100::53", "fe80::1", "10.20.30.40"} {
		t.Run(addr, func(t *testing.T) {
			c := base
			ip := netip.MustParseAddr(addr)
			pin := netip.PrefixFrom(ip, ip.BitLen()).String()
			c.DNSServers = []netip.Addr{ip}
			c.ProtectedAllow = []Rule{rule(pin, TCP, PortRange{53, 53}), rule(pin, UDP, PortRange{53, 53})}
			legacy := resolved(t, c, Request{Internet: new(true)})
			if addr == "10.20.30.40" {
				if err := ValidateTopologyCeiling(c, top); err != nil {
					t.Fatalf("legitimate private resolver refused: %v", err)
				}
				compiled(t, c, legacy, top)
				return
			}
			if err := ValidateTopologyCeiling(c, top); !errors.Is(err, ErrIncompatible) {
				t.Errorf("preflight accepted a slot resolver: %v", err)
			}
			if _, err := Compile(c, legacy, top); !errors.Is(err, ErrIncompatible) {
				t.Errorf("compile accepted a legacy slot resolver: %v", err)
			}
		})
	}
}

func TestTopologySlotIsolationOverridesDomainExceptions(t *testing.T) {
	c, top := slotIsolationFixture()
	c.Domains = []DomainRule{domainRule("api.example.com", TCP, PortRange{8080, 8081})}
	c.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	request := Request{AllowDomains: []string{"api.example.com"}}
	captured := resolved(t, c.WithSlotIsolation(top), request)
	legacy := resolved(t, c, request)
	if _, err := Compile(c, legacy, top); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("restore accepted legacy domain exceptions covering slots: %v", err)
	}
	plan := compiled(t, c, captured, top)
	if !strings.Contains(plan.NamespaceNFT, "ip daddr 172.31.10.1/32 meta l4proto tcp tcp dport { 53 }") {
		t.Fatal("slot exclusion blocked DNS to the dedicated gateway proxy")
	}
	fresh, err := NewDomainDestinationPolicyForTopology(c, captured, top)
	if err != nil {
		t.Fatal(err)
	}
	live, err := ReconstructDomainDestinationPolicyForTopology(legacy, nil, top)
	if err != nil {
		t.Fatal(err)
	}
	for _, policy := range []struct {
		name string
		dp   *DomainDestinationPolicy
	}{{"new", fresh}, {"existing", live}} {
		t.Run(policy.name, func(t *testing.T) {
			lease := DomainLease{Domain: "api.example.com", ExpiresAt: time.Unix(1000, 0)}
			for _, addr := range []string{"10.200.8.12", "172.30.0.2", "172.31.10.1", "fd00:100:0:2::2", "fd00:200::3", "fe80::1"} {
				lease.Address = netip.MustParseAddr(addr)
				if _, err := MapDomainLease(policy.dp, lease); !errors.Is(err, ErrNotPermitted) {
					t.Errorf("domain resolution granted a lease to %s: %v", addr, err)
				}
			}
			lease.Address = netip.MustParseAddr("10.20.30.40")
			if _, err := MapDomainLease(policy.dp, lease); err != nil {
				t.Fatalf("legitimate private domain lease refused: %v", err)
			}
			rules, err := policy.dp.AuthorizeAddress(lease.Domain, lease.Address)
			if err != nil || !permits(rules, lease.Address.String(), TCP, 8080) || permits(rules, lease.Address.String(), TCP, 8081) {
				t.Fatalf("private domain exception lost or broadened: %v, %v", rules, err)
			}
		})
	}
}
