package egress

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestProjectDomainSetsAndCompileDomainProjection(t *testing.T) {
	c := ceiling(Allowlist)
	c.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	c.Domains = []DomainRule{
		domainRule("*.example.com", TCP, PortRange{443, 443}, PortRange{8443, 8443}),
		domainRule("api.example.com", TCP, PortRange{9000, 9000}),
		domainRule("api.example.com", UDP, PortRange{443, 443}),
	}
	c.ProtectedAllow = []Rule{
		rule("10.42.7.8/32", TCP, PortRange{8443, 8443}, PortRange{9000, 9000}),
	}
	captured := resolved(t, c, Request{Internet: new(true)})

	specs, err := ProjectDomainSets(captured)
	if err != nil {
		t.Fatal(err)
	}
	// 3 IPv4 ordinary domain sets + 1 IPv4 protected-narrowed set (*.example.com ∩ 8443,9000 = 8443).
	if len(specs) != 4 {
		t.Fatalf("expected 4 projected sets, got %d: %+v", len(specs), specs)
	}
	for _, s := range specs {
		if !ValidDomainSetName(s.Name) || s.Family != "ipv4" || s.MaxSize != MaxDomainSetElements || !validDigest(s.RuleID) {
			t.Fatalf("invalid set spec: %+v", s)
		}
	}
	if !specs[3].Protected || !slices.Equal(specs[3].Ports, []PortRange{{8443, 8443}}) {
		t.Fatalf("expected protected-narrowed port-8443 set, got %+v", specs[3])
	}

	top := topology()
	// Public Compile and Reconstruct render identical deterministic sets and rules.
	plan, err := Compile(c, captured, top)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.DomainSets) != 4 || !validDigest(plan.Digest) {
		t.Fatalf("unexpected domain plan: sets=%d digest=%q", len(plan.DomainSets), plan.Digest)
	}
	for _, required := range []string{
		" set cg_d4_0000 {\n  type ipv4_addr\n  flags timeout\n  size 256\n }",
		" set cg_dp4_0000 {\n  type ipv4_addr\n  flags timeout\n  size 256\n }",
		"ct direction original ip daddr 172.30.0.1/32 meta l4proto tcp tcp dport { 53 } ct mark set ",
		"ct direction original ip daddr 172.30.0.1/32 meta l4proto udp udp dport { 53 } ct mark set ",
		"ct direction original ip daddr @cg_d4_0000 meta l4proto tcp tcp dport { 443, 8443 } ct mark set ",
		"ct direction original ip daddr @cg_dp4_0000 meta l4proto tcp tcp dport { 8443 } ct mark set ",
	} {
		if !strings.Contains(plan.NamespaceNFT, required) {
			t.Fatalf("missing domain nft projection %q in:\n%s", required, plan.NamespaceNFT)
		}
	}
	// Direct guest access to upstream numeric resolver 192.0.2.53:53 MUST NOT
	// be emitted for domain-bearing captures (all guest DNS goes via slot proxy).
	if strings.Contains(plan.NamespaceNFT, "192.0.2.53") {
		t.Fatalf("domain capture leaked direct upstream resolver rule:\n%s", plan.NamespaceNFT)
	}
	reconstructed, err := Reconstruct(captured, top)
	if err != nil || !same(plan, reconstructed) {
		t.Fatalf("Reconstruct diverged: err=%v", err)
	}
	if proj, err := CompileDomainProjection(c, captured, top); err != nil || !same(plan, proj) {
		t.Fatalf("CompileDomainProjection diverged from Compile: err=%v", err)
	}
	if recProj, err := ReconstructDomainProjection(captured, top); err != nil || !same(plan, recProj) {
		t.Fatalf("ReconstructDomainProjection diverged from Reconstruct: err=%v", err)
	}
}

func TestMapDomainLeaseExactCoverageAndNoBroadening(t *testing.T) {
	c := ceiling(Allowlist)
	c.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	c.Domains = []DomainRule{
		domainRule("*.example.com", TCP, PortRange{443, 443}, PortRange{8443, 8443}),
		domainRule("api.example.com", TCP, PortRange{9000, 9000}),
	}
	c.ProtectedAllow = []Rule{
		rule("10.42.7.8/32", TCP, PortRange{8443, 8443}, PortRange{9000, 9000}),
	}
	captured := resolved(t, c, Request{
		Internet:    new(true),
		DenyDomains: []string{"blocked.example.com"},
		DenyOut:     []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
	})
	top := topology()
	dp, err := NewDomainDestinationPolicyForTopology(c, captured, top)
	if err != nil {
		t.Fatal(err)
	}
	specs, err := ProjectDomainSets(captured)
	if err != nil {
		t.Fatal(err)
	}
	specByName := make(map[string]DomainSetSpec, len(specs))
	for _, s := range specs {
		specByName[s.Name] = s
	}
	exp := time.Date(2026, 12, 5, 12, 5, 0, 0, time.UTC)

	// 1. Public IP for api.example.com gets 443, 8443 (cg_d4_0000) + 9000 (cg_d4_0001).
	pubAddr := netip.MustParseAddr("198.51.100.10")
	pubRules, err := dp.AuthorizeAddress("api.example.com", pubAddr)
	if err != nil {
		t.Fatal(err)
	}
	pubGrants, err := MapDomainLease(dp, DomainLease{
		Domain:    "api.example.com",
		Address:   pubAddr,
		Rules:     pubRules,
		ExpiresAt: exp,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pubGrants) != 2 {
		t.Fatalf("expected 2 sets for public api.example.com, got %+v", pubGrants)
	}
	var pubUnion []PortRange
	for _, g := range pubGrants {
		pubUnion = unionPorts(pubUnion, specByName[g.SetName].Ports)
	}
	if !slices.Equal(pubUnion, []PortRange{{443, 443}, {8443, 8443}, {9000, 9000}}) {
		t.Fatalf("public set port union=%v", pubUnion)
	}

	// 2. Protected IP 10.42.7.8 for api.example.com MUST ONLY map to ports 8443 + 9000, NEVER 443!
	protAddr := netip.MustParseAddr("10.42.7.8")
	protRules, err := dp.AuthorizeAddress("api.example.com", protAddr)
	if err != nil {
		t.Fatal(err)
	}
	protGrants, err := MapDomainLease(dp, DomainLease{
		Domain:    "api.example.com",
		Address:   protAddr,
		Rules:     protRules,
		ExpiresAt: exp,
	})
	if err != nil {
		t.Fatal(err)
	}
	var protUnion []PortRange
	for _, g := range protGrants {
		ps := specByName[g.SetName].Ports
		if len(intersectPorts(ps, []PortRange{{443, 443}})) > 0 {
			t.Fatalf("protected lease selected set %s granting forbidden port 443", g.SetName)
		}
		protUnion = unionPorts(protUnion, ps)
	}
	if !slices.Equal(protUnion, []PortRange{{8443, 8443}, {9000, 9000}}) {
		t.Fatalf("protected set port union=%v, want [8443, 9000]", protUnion)
	}

	// 3. Denied domain, nil policy, IPv6 when disabled, forged protected/metadata/gateway/denyOut IPs,
	//    and forged broader port claims (10.42.7.8:443) ALL fail closed.
	if _, err := MapDomainLease(nil, DomainLease{Domain: "api.example.com", Address: pubAddr, Rules: pubRules, ExpiresAt: exp}); !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("nil policy accepted: %v", err)
	}
	if _, err := MapDomainLease(dp, DomainLease{
		Domain:    "blocked.example.com",
		Address:   pubAddr,
		Rules:     pubRules,
		ExpiresAt: exp,
	}); !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("denied domain mapped: %v", err)
	}
	if _, err := MapDomainLease(dp, DomainLease{
		Domain:    "api.example.com",
		Address:   netip.MustParseAddr("2001:db8::1"),
		Rules:     []Rule{rule("2001:db8::1/128", TCP, PortRange{443, 443})},
		ExpiresAt: exp,
	}); !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("IPv6 lease mapped while IPv6 disabled: %v", err)
	}
	if _, err := MapDomainLease(dp, DomainLease{
		Domain:    "api.example.com",
		Address:   pubAddr,
		Rules:     []Rule{rule("198.51.100.10/32", TCP, PortRange{22, 22})},
		ExpiresAt: exp,
	}); !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("unauthorized port 22 mapped: %v", err)
	}
	for _, forged := range []DomainLease{
		{Domain: "api.example.com", Address: netip.MustParseAddr("169.254.169.254"), Rules: []Rule{rule("169.254.169.254/32", TCP, PortRange{443, 443})}, ExpiresAt: exp},
		{Domain: "api.example.com", Address: netip.MustParseAddr("127.0.0.1"), Rules: []Rule{rule("127.0.0.1/32", TCP, PortRange{443, 443})}, ExpiresAt: exp},
		{Domain: "api.example.com", Address: netip.MustParseAddr("172.30.0.1"), Rules: []Rule{rule("172.30.0.1/32", TCP, PortRange{443, 443})}, ExpiresAt: exp},
		{Domain: "api.example.com", Address: netip.MustParseAddr("203.0.113.8"), Rules: []Rule{rule("203.0.113.8/32", TCP, PortRange{443, 443})}, ExpiresAt: exp},
		{Domain: "api.example.com", Address: protAddr, Rules: []Rule{rule("10.42.7.8/32", TCP, PortRange{443, 443})}, ExpiresAt: exp},
	} {
		if _, err := MapDomainLease(dp, forged); !errors.Is(err, ErrNotPermitted) {
			t.Fatalf("forged lease %+v bypassed destination authorization: %v", forged, err)
		}
	}
}

func TestProjectDomainSetsDualStackIPv6AndNumericEmpty(t *testing.T) {
	// Numeric-only capture produces nil DomainSets and identical deny golden.
	numCap := resolved(t, ceiling(Deny), Request{})
	if sets, err := ProjectDomainSets(numCap); err != nil || sets != nil {
		t.Fatalf("numeric capture produced sets=%v err=%v", sets, err)
	}

	c := ceiling(Allowlist)
	c.IPv6.Enabled = true
	c.DNSServers = []netip.Addr{netip.MustParseAddr("2001:db8:53::53")}
	c.Domains = []DomainRule{domainRule("v6.example.com", TCP, PortRange{443, 443})}
	captured := resolved(t, c, Request{Internet: new(true)})
	specs, err := ProjectDomainSets(captured)
	if err != nil || len(specs) != 2 {
		t.Fatalf("expected IPv4+IPv6 sets, got %+v err=%v", specs, err)
	}
	if specs[0].Name != "cg_d4_0000" || specs[0].Family != "ipv4" || specs[1].Name != "cg_d6_0000" || specs[1].Family != "ipv6" {
		t.Fatalf("unexpected dual-stack specs: %+v", specs)
	}

	top := topology()
	top.Guest6 = netip.MustParseAddr("2001:db8:1::2")
	top.Gateway6 = netip.MustParseAddr("fe80::1")
	top.UplinkHost6 = netip.MustParseAddr("2001:db8:ffff::2")
	top.UplinkPeer6 = netip.MustParseAddr("2001:db8:ffff::3")
	top.SlotNetworks = append(top.SlotNetworks, netip.MustParsePrefix("2001:db8:1::/64"))
	plan, err := CompileDomainProjection(c, captured, top)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.NamespaceNFT, " set cg_d6_0000 {\n  type ipv6_addr\n  flags timeout\n  size 256\n }") ||
		!strings.Contains(plan.NamespaceNFT, "ct direction original ip6 daddr @cg_d6_0000 meta l4proto tcp tcp dport { 443 }") {
		t.Fatalf("missing IPv6 domain set in:\n%s", plan.NamespaceNFT)
	}
}
