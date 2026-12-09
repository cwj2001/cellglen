package egress

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func domainRule(domain string, protocol Protocol, ps ...PortRange) DomainRule {
	return DomainRule{Domain: domain, Protocol: protocol, Ports: ps}
}

func TestCanonicalDomainNameAndPattern(t *testing.T) {
	for _, tc := range []struct {
		raw, want string
	}{
		{"example.com", "example.com"},
		{"API.Example.COM.", "api.example.com"},
		{"a-1.b-2.example.test", "a-1.b-2.example.test"},
		{"xn--bcher-kva.example", "xn--bcher-kva.example"},
		{"123.example", "123.example"},
	} {
		got, err := CanonicalDomainName(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("CanonicalDomainName(%q)=(%q,%v), want %q", tc.raw, got, err, tc.want)
		}
		pat, err := CanonicalDomainPattern(tc.raw)
		if err != nil || pat != tc.want {
			t.Fatalf("CanonicalDomainPattern(%q)=(%q,%v), want %q", tc.raw, pat, err, tc.want)
		}
	}

	for _, tc := range []struct {
		raw, want string
	}{
		{"*.example.com", "*.example.com"},
		{"*.Sub.Example.COM.", "*.sub.example.com"},
	} {
		got, err := CanonicalDomainPattern(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("CanonicalDomainPattern(%q)=(%q,%v), want %q", tc.raw, got, err, tc.want)
		}
		if _, err := CanonicalDomainName(tc.raw); err == nil {
			t.Fatalf("CanonicalDomainName accepted wildcard %q", tc.raw)
		}
	}

	maxLabel := strings.Repeat("a", 63)
	valid253 := maxLabel + "." + maxLabel + "." + maxLabel + "." + strings.Repeat("b", 57) + ".com"
	if len(valid253) != MaxDomainLength {
		t.Fatalf("test fixture length=%d", len(valid253))
	}
	if _, err := CanonicalDomainName(valid253); err != nil {
		t.Fatalf("valid 253-byte name rejected: %v", err)
	}
	// Wildcard over a 252-byte suffix cannot match any <=253-byte FQDN.
	suffix252 := strings.Repeat("a", 62) + "." + maxLabel + "." + maxLabel + "." + strings.Repeat("b", 57) + ".com"
	if len(suffix252) != MaxDomainLength-1 {
		t.Fatalf("test fixture length=%d", len(suffix252))
	}
	if _, err := CanonicalDomainPattern("*." + suffix252); err == nil {
		t.Fatal("oversized wildcard suffix accepted")
	}

	for _, bad := range []string{
		"", ".", "..", "localhost", "metadata", "example", ".example.com", "example.com..",
		"a..example.com", "-a.example.com", "a-.example.com", "a_b.example.com",
		"api.example.com:443", "https://example.com", "example.com/path", "api.example.com ",
		"192.0.2.1", "2001:db8::1", "1.2.3.4", "foo.123", "bücher.example",
		"*", "*.", "*.com", "*.localhost", "*example.com", "a.*.example.com", "*.*.example.com", "foo*.example.com",
		strings.Repeat("a", 64) + ".example.com",
		valid253 + "x",
	} {
		if _, err := CanonicalDomainPattern(bad); err == nil {
			t.Fatalf("CanonicalDomainPattern accepted invalid input %q", bad)
		}
		if _, err := CanonicalDomainName(bad); err == nil {
			t.Fatalf("CanonicalDomainName accepted invalid input %q", bad)
		}
	}
}

func TestDomainWildcardMatchingSemantics(t *testing.T) {
	if !DomainMatches("api.example.com", "*.example.com") {
		t.Fatal("single-label subdomain did not match wildcard")
	}
	if !DomainMatches("v1.api.example.com", "*.example.com") {
		t.Fatal("multi-label subdomain did not match wildcard")
	}
	if DomainMatches("example.com", "*.example.com") {
		t.Fatal("wildcard must never match apex")
	}
	if DomainMatches("notexample.com", "*.example.com") {
		t.Fatal("wildcard matched non-label suffix")
	}
	if DomainMatches("API.EXAMPLE.COM.", "api.example.com") != true {
		t.Fatal("canonical exact match failed")
	}
	if DomainMatches("*.example.com", "*.example.com") {
		t.Fatal("wildcard query name must not match")
	}
}

func TestDomainCanonicalizationAndPortIntersection(t *testing.T) {
	c := ceiling(Allowlist)
	c.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	c.Domains = []DomainRule{
		domainRule("*.Example.COM", TCP, PortRange{440, 445}, PortRange{53, 53}),
		domainRule("api.example.com", TCP, PortRange{443, 443}, PortRange{8443, 8443}),
	}
	req := Request{
		Native: &Selection{
			Mode: Allowlist,
			Domains: []DomainRule{
				domainRule("sub.api.example.com", TCP, PortRange{443, 450}),
				domainRule("api.example.com", TCP, PortRange{443, 443}, PortRange{8440, 8445}),
				domainRule("*.sub.example.com", TCP, PortRange{443, 444}),
				domainRule("blocked.other.example", TCP, PortRange{443, 443}),
			},
		},
	}
	got := resolved(t, c, req)
	// Order-independent identity: reverse request rules and confirm identical digest.
	reqRev := Request{
		Native: &Selection{
			Mode:    Allowlist,
			Domains: slices.Clone(req.Native.Domains),
		},
	}
	slices.Reverse(reqRev.Native.Domains)
	other := resolved(t, c, reqRev)
	if got.Digest != other.Digest {
		t.Fatalf("domain rule order changed digest: %s != %s", got.Digest, other.Digest)
	}

	want := []DomainRule{
		domainRule("*.sub.example.com", TCP, PortRange{443, 444}),
		domainRule("api.example.com", TCP, PortRange{443, 443}, PortRange{8443, 8443}),
		domainRule("sub.api.example.com", TCP, PortRange{443, 445}),
	}
	if !same(got.Domains, want) {
		t.Fatalf("unexpected intersected domains:\ngot:  %+v\nwant: %+v", got.Domains, want)
	}
	if len(got.Effective) != 0 {
		t.Fatalf("domain-only request unexpectedly granted numeric rules: %+v", got.Effective)
	}
	if len(got.DNS) != 2 {
		t.Fatalf("expected captured DNS resolvers, got %+v", got.DNS)
	}
	// Port 53 only domain request is refused because domain rules cannot grant DNS.
	port53Only := Request{
		Native: &Selection{
			Mode:    Allowlist,
			Domains: []DomainRule{domainRule("api.example.com", UDP, PortRange{53, 53})},
		},
	}
	if _, err := Resolve(c, port53Only); !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("port-53-only domain rule must refuse, got %v", err)
	}
	// Missing resolvers must refuse domain policy.
	noDNS := c
	noDNS.DNSServers = nil
	if _, err := Resolve(noDNS, req); !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("domain policy without resolvers must refuse, got %v", err)
	}
}

func TestDomainCapturedRoundTripRestoreAndTamperDetection(t *testing.T) {
	c := ceiling(Allowlist)
	c.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	c.Domains = []DomainRule{domainRule("*.example.com", TCP, PortRange{443, 443})}
	c.ProtectedAllow = []Rule{rule("10.42.7.8/32", TCP, PortRange{443, 443})}
	req := Request{
		Internet:     new(true),
		DenyDomains:  []string{"*.blocked.example.com"},
		AllowDomains: []string{"ok.blocked.example.com"},
	}
	got := resolved(t, c, req)
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	decodedCap, err := DecodeCaptured(raw)
	if err != nil || !same(got, decodedCap) {
		t.Fatalf("DecodeCaptured roundtrip failed: %v", err)
	}

	// Name evaluation: wildcard allowed, denied subdomain blocked, explicit allow overrides deny.
	if _, grants, ok := decodedCap.DomainGrantsForName("api.example.com"); !ok || len(grants) != 1 || !slices.Equal(grants[0].Ports, []PortRange{{443, 443}}) {
		t.Fatalf("api.example.com grants=%+v ok=%v", grants, ok)
	}
	if _, _, ok := decodedCap.DomainGrantsForName("bad.blocked.example.com"); ok {
		t.Fatal("denied subdomain was permitted")
	}
	if _, _, ok := decodedCap.DomainGrantsForName("ok.blocked.example.com"); !ok {
		t.Fatal("explicit allowDomains override did not win over denyDomains")
	}
	if _, _, ok := decodedCap.DomainGrantsForName("example.com"); ok {
		t.Fatal("wildcard matched apex")
	}

	// Restore compatibility checks.
	if err := CheckRestore(c, decodedCap); err != nil {
		t.Fatalf("same-ceiling restore failed: %v", err)
	}
	allowCeiling := ceiling(Allow)
	allowCeiling.DNSServers = c.DNSServers
	allowCeiling.ProtectedAllow = c.ProtectedAllow
	if err := CheckRestore(allowCeiling, decodedCap); err != nil {
		t.Fatalf("broader allow-ceiling restore failed: %v", err)
	}
	narrowerPort := c
	narrowerPort.Domains = []DomainRule{domainRule("*.example.com", TCP, PortRange{8443, 8443})}
	if err := CheckRestore(narrowerPort, decodedCap); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("narrower port ceiling accepted restore: %v", err)
	}
	narrowerDomain := c
	narrowerDomain.Domains = []DomainRule{domainRule("api.example.com", TCP, PortRange{443, 443})}
	if err := CheckRestore(narrowerDomain, decodedCap); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("narrower domain ceiling accepted restore: %v", err)
	}
	noProtAllow := c
	noProtAllow.ProtectedAllow = nil
	if err := CheckRestore(noProtAllow, decodedCap); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("missing domain protected exception accepted restore: %v", err)
	}
	denyCeiling := ceiling(Deny)
	if err := CheckRestore(denyCeiling, decodedCap); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("deny ceiling accepted domain restore: %v", err)
	}

	// Tampering: dropping DomainDeny and recomputing Digest must fail ValidateCaptured.
	tampered := decodedCap
	tampered.DomainDeny = nil
	tampered.Digest = ""
	tampered.Digest = digest(tampered)
	if err := ValidateCaptured(tampered); err == nil {
		t.Fatal("tampered capture with dropped DomainDeny accepted")
	}
	// Tampering: adding port 53 to captured domain rule must fail ValidateCaptured.
	tampered = decodedCap
	tampered.Domains = []DomainRule{domainRule("*.example.com", TCP, PortRange{53, 53}, PortRange{443, 443})}
	tampered.Digest = ""
	tampered.Digest = digest(tampered)
	if err := ValidateCaptured(tampered); err == nil {
		t.Fatal("tampered capture with port 53 domain rule accepted")
	}
	// Domain deny over unrestricted Allow ceiling with Internet=true must refuse (cannot enforce).
	if _, err := Resolve(allowCeiling, Request{Internet: new(true), DenyDomains: []string{"bad.example.com"}}); !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("unenforceable denyDomains over allow ceiling accepted: %v", err)
	}
}

func TestDomainDestinationPolicyProtectionAndNumericOverrides(t *testing.T) {
	c := ceiling(Allow)
	c.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	c.Protected = []netip.Prefix{netip.MustParsePrefix("198.51.100.12/32")}
	c.ProtectedAllow = []Rule{rule("10.42.7.8/32", TCP, PortRange{8443, 8443})}

	req := Request{
		AllowDomains: []string{"api.example.com"},
		DenyOut:      []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		AllowOut:     []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")},
	}
	top := topology()
	top.ControlAddresses = []netip.Addr{netip.MustParseAddr("198.51.100.99")}
	// Control address must be in ceiling.Protected when using topology.
	c.Protected = append(c.Protected, netip.MustParsePrefix("198.51.100.99/32"))
	captured := resolved(t, c, req)

	dp, err := NewDomainDestinationPolicyForTopology(c, captured, top)
	if err != nil {
		t.Fatal(err)
	}

	// Public destination permitted (without port 53).
	rules, err := dp.AuthorizeAddress("api.example.com", netip.MustParseAddr("198.51.100.5"))
	if err != nil {
		t.Fatalf("public IP refused: %v", err)
	}
	if !permits(rules, "198.51.100.5", TCP, 443) || permits(rules, "198.51.100.5", TCP, 53) || permits(rules, "198.51.100.5", UDP, 53) {
		t.Fatalf("unexpected public lease rules: %+v", rules)
	}

	// Explicit numeric allowOut overrides denyOut for resolved domain IPs; non-overridden denyOut is blocked.
	if _, err := dp.AuthorizeAddress("api.example.com", netip.MustParseAddr("203.0.113.8")); !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("inherited numeric denyOut was not enforced: %v", err)
	}
	if _, err := dp.AuthorizeAddress("api.example.com", netip.MustParseAddr("203.0.113.7")); err != nil {
		t.Fatalf("explicit numeric allowOut did not override denyOut: %v", err)
	}

	// Protected private, metadata, host, slot, control, invalid, IPv4-mapped IPv6, and disabled IPv6 all refused.
	for _, blocked := range []string{
		"10.0.0.1", "172.16.0.1", "192.168.1.1", "127.0.0.1", "169.254.169.254",
		"100.64.0.1", "172.30.0.1", "172.30.0.2", "10.200.0.2",
		"198.51.100.12", "198.51.100.99",
		"0.0.0.1", "224.0.0.1", "255.255.255.255",
		"::ffff:198.51.100.5", "::ffff:169.254.169.254",
		"2001:db8::1", "fd00:ec2::254", "64:ff9b::198.51.100.5",
	} {
		if _, err := dp.AuthorizeAddress("api.example.com", netip.MustParseAddr(blocked)); !errors.Is(err, ErrNotPermitted) {
			t.Fatalf("protected/invalid/disabled address %s was allowed: %v", blocked, err)
		}
	}

	// Explicit ProtectedAllow permits ONLY the excepted port/protocol.
	rules, err = dp.AuthorizeAddress("api.example.com", netip.MustParseAddr("10.42.7.8"))
	if err != nil {
		t.Fatalf("protectedAllow address refused: %v", err)
	}
	if !permits(rules, "10.42.7.8", TCP, 8443) || permits(rules, "10.42.7.8", TCP, 443) || permits(rules, "10.42.7.8", UDP, 8443) {
		t.Fatalf("protectedAllow broadened beyond exception: %+v", rules)
	}

	// Unpermitted domain name always refused even for public IP.
	if _, err := dp.AuthorizeAddress("other.example.com", netip.MustParseAddr("198.51.100.5")); !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("unselected domain allowed: %v", err)
	}

	// Broader destination node ProtectedAllow cannot broaden a capture accepted without that exception.
	narrowSource := ceiling(Allowlist)
	narrowSource.DNSServers = c.DNSServers
	narrowSource.Domains = []DomainRule{domainRule("api.example.com", TCP, PortRange{8443, 8443})}
	capturedNoProt := resolved(t, narrowSource, Request{Internet: new(true)})
	broaderDest := narrowSource
	broaderDest.ProtectedAllow = []Rule{rule("10.42.7.8/32", TCP, PortRange{8443, 8443})}
	dpBroader, err := NewDomainDestinationPolicy(broaderDest, capturedNoProt, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dpBroader.AuthorizeAddress("api.example.com", netip.MustParseAddr("10.42.7.8")); !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("broader destination ProtectedAllow broadened frozen capture: %v", err)
	}
}

func TestNumericCaptureEncodingRemainsByteIdentical(t *testing.T) {
	c := ceiling(Allowlist)
	c.Rules = []Rule{rule("203.0.113.0/24", TCP, PortRange{443, 443})}
	c.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	got := resolved(t, c, Request{Internet: new(true)})
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, absent := range []string{`"domains"`, `"domainDeny"`, `"domainProtectedAllow"`, `"allowDomains"`, `"denyDomains"`} {
		if strings.Contains(s, absent) {
			t.Fatalf("numeric capture leaked optional domain field %s: %s", absent, s)
		}
	}
}

func TestActivatedDomainCodecsAndCompilePaths(t *testing.T) {
	// Public E2B network.allowOut / denyOut accept canonical domains and wildcards alongside CIDRs.
	reqE2B, err := DecodeRequest([]byte(`{"network":{"allowOut":["API.Example.COM.","*.cdn.example.com","203.0.113.7/24"],"denyOut":["bad.cdn.example.com","198.51.100.1"]}}`))
	if err != nil {
		t.Fatalf("DecodeRequest E2B domain+CIDR failed: %v", err)
	}
	if !same(reqE2B.AllowDomains, []string{"*.cdn.example.com", "api.example.com"}) ||
		!same(reqE2B.DenyDomains, []string{"bad.cdn.example.com"}) ||
		len(reqE2B.AllowOut) != 1 || len(reqE2B.DenyOut) != 1 {
		t.Fatalf("unexpected decoded E2B domains/CIDRs: %+v", reqE2B)
	}

	// Native egress.domains accepts canonical domain rules and rejects invalid patterns/modes.
	reqNative, err := DecodeRequest([]byte(`{"egress":{"mode":"allowlist","domains":[{"domain":"API.Example.COM","protocol":"tcp","ports":[[443,443]]}]}}`))
	if err != nil || reqNative.Native == nil || len(reqNative.Native.Domains) != 1 || reqNative.Native.Domains[0].Domain != "api.example.com" {
		t.Fatalf("DecodeRequest native domain failed: req=%+v err=%v", reqNative, err)
	}
	for _, bad := range []string{
		`{"egress":{"mode":"deny","domains":[{"domain":"api.example.com","protocol":"tcp","ports":[[443,443]]}]}}`,
		`{"egress":{"mode":"allowlist","domains":[{"domain":"*.com","protocol":"tcp","ports":[[443,443]]}]}}`,
		`{"egress":{"mode":"allowlist","domains":[{"domain":"api.example.com","protocol":"icmp","ports":[[443,443]]}]}}`,
		`{"egress":{"mode":"allowlist","domains":[{"domain":"api.example.com","protocol":"tcp","ports":[]}]}}`,
		`{"egress":{"mode":"allowlist","Domains":[]}}`,
	} {
		if _, err := DecodeRequest([]byte(bad)); err == nil {
			t.Fatalf("DecodeRequest accepted invalid domain payload: %s", bad)
		}
	}

	// Ceiling and internal declaration codecs accept canonical domain rules and reject invalid inputs.
	c, err := DecodeCeiling([]byte(`{"version":1,"mode":"allowlist","ipv6":{"enabled":false},"dnsServers":["192.0.2.53"],"domains":[{"domain":"*.Example.COM","protocol":"tcp","ports":[[443,443]]}]}`))
	if err != nil || len(c.Domains) != 1 || c.Domains[0].Domain != "*.example.com" {
		t.Fatalf("DecodeCeiling domain failed: c=%+v err=%v", c, err)
	}
	if _, err := DecodeCeiling([]byte(`{"version":1,"mode":"deny","ipv6":{"enabled":false},"domains":[{"domain":"api.example.com","protocol":"tcp","ports":[[443,443]]}]}`)); err == nil {
		t.Fatal("DecodeCeiling accepted domains in deny mode")
	}
	decl, err := DecodeDeclaration([]byte(`{"allowDomains":["API.Example.COM"],"denyDomains":["bad.example.com"]}`))
	if err != nil || !same(decl.AllowDomains, []string{"api.example.com"}) || !same(decl.DenyDomains, []string{"bad.example.com"}) {
		t.Fatalf("DecodeDeclaration domain failed: decl=%+v err=%v", decl, err)
	}

	// Compile and Reconstruct produce deterministic nft projections for domain captures
	// and deny captures under domain-bearing ceilings.
	captured := resolved(t, c, Request{Internet: new(true)})
	top := topology()
	plan, err := Compile(c, captured, top)
	if err != nil || len(plan.DomainSets) != 1 || !validDigest(plan.Digest) {
		t.Fatalf("Compile domain capture failed: sets=%d err=%v", len(plan.DomainSets), err)
	}
	reconstructed, err := Reconstruct(captured, top)
	if err != nil || !same(plan, reconstructed) {
		t.Fatalf("Reconstruct diverged from Compile: err=%v", err)
	}
	denyCap := resolved(t, c, Request{})
	denyPlan, err := Compile(c, denyCap, top)
	if err != nil || len(denyPlan.DomainSets) != 0 {
		t.Fatalf("Compile deny capture under domain ceiling failed: sets=%d err=%v", len(denyPlan.DomainSets), err)
	}
}

func TestReconstructDomainDestinationPolicyForTopology(t *testing.T) {
	c := ceiling(Allowlist)
	c.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	c.Rules = []Rule{rule("198.51.100.0/24", TCP, PortRange{443, 443})}
	c.Domains = []DomainRule{domainRule("*.example.com", TCP, PortRange{443, 443})}
	c.ProtectedAllow = []Rule{rule("10.42.7.8/32", TCP, PortRange{443, 443})}
	captured := resolved(t, c, Request{
		AllowOut:     []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		AllowDomains: []string{"*.example.com"},
		DenyOut:      []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
	})

	// Add both an operator Protected prefix and a new host interface IP that
	// overlap captured.Effective (198.51.100.0/24). Admission CheckRestore
	// would reject this for new restores, but live-slot reconstruction must
	// keep authorizing unrelated domains while blocking the newly protected IPs.
	top := topology()
	top.HostAddresses = append(top.HostAddresses, netip.MustParseAddr("198.51.100.100"))
	extraProtected := []netip.Prefix{netip.MustParsePrefix("198.51.100.99/32")}

	dp, err := ReconstructDomainDestinationPolicyForTopology(captured, extraProtected, top)
	if err != nil {
		t.Fatalf("ReconstructDomainDestinationPolicyForTopology failed on overlapping Effective: %v", err)
	}
	if _, err := dp.AuthorizeAddress("api.example.com", netip.MustParseAddr("93.184.216.34")); err != nil {
		t.Fatalf("unrelated public IP refused: %v", err)
	}
	if _, err := dp.AuthorizeAddress("api.example.com", netip.MustParseAddr("10.42.7.8")); err != nil {
		t.Fatalf("frozen DomainProtectedAllow refused: %v", err)
	}
	for _, blocked := range []string{"198.51.100.99", "198.51.100.100", "169.254.169.254", "203.0.113.5", "10.0.0.1"} {
		if _, err := dp.AuthorizeAddress("api.example.com", netip.MustParseAddr(blocked)); !errors.Is(err, ErrNotPermitted) {
			t.Fatalf("protected/denied IP %s was not refused: %v", blocked, err)
		}
	}

	// Tampered capture and IPv6 topology mismatch must still fail closed.
	tampered := captured
	tampered.Digest = strings.Repeat("0", 64)
	if _, err := ReconstructDomainDestinationPolicyForTopology(tampered, nil, top); err == nil {
		t.Fatal("accepted tampered capture")
	}
	topV6 := top
	topV6.Guest6 = netip.MustParseAddr("2001:db8:1::2")
	topV6.Gateway6 = netip.MustParseAddr("fe80::1")
	topV6.UplinkHost6 = netip.MustParseAddr("2001:db8:ffff::2")
	topV6.UplinkPeer6 = netip.MustParseAddr("2001:db8:ffff::3")
	topV6.SlotNetworks = append(topV6.SlotNetworks, netip.MustParsePrefix("2001:db8:1::/64"))
	if _, err := ReconstructDomainDestinationPolicyForTopology(captured, nil, topV6); err == nil {
		t.Fatal("accepted IPv6 topology mismatch")
	}
}

func TestDomainIPv6ProtectionAndImmutability(t *testing.T) {
	c := ceiling(Allowlist)
	c.IPv6.Enabled = true
	c.DNSServers = []netip.Addr{netip.MustParseAddr("2001:db8:53::53")}
	c.Domains = []DomainRule{domainRule("*.example.com", TCP, PortRange{443, 443})}
	c.ProtectedAllow = []Rule{
		rule("fd00:ec2::254/128", TCP, PortRange{443, 443}),
		rule("64:ff9b::198.51.100.5/128", TCP, PortRange{443, 443}), // invalid transition range cannot be excepted
	}
	req := Request{
		Native: &Selection{
			Mode:    Allowlist,
			Domains: []DomainRule{domainRule("v6.example.com", TCP, PortRange{443, 443})},
		},
	}
	captured := resolved(t, c, req)
	before, _ := json.Marshal(captured)
	// Mutating inputs after Resolve must not affect Captured.
	c.Domains[0].Ports[0][0] = 1
	req.Native.Domains[0].Ports[0][0] = 2
	after, _ := json.Marshal(captured)
	if string(before) != string(after) {
		t.Fatal("captured domain policy aliased mutable input")
	}

	c.Domains[0].Ports[0][0] = 443
	dp, err := NewDomainDestinationPolicy(c, captured, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !dp.IPv6Enabled() {
		t.Fatal("expected IPv6 enabled")
	}
	if _, err := dp.AuthorizeAddress("v6.example.com", netip.MustParseAddr("2001:db8:43::1")); err != nil {
		t.Fatalf("public IPv6 refused: %v", err)
	}
	if _, err := dp.AuthorizeAddress("v6.example.com", netip.MustParseAddr("fd00:ec2::254")); err != nil {
		t.Fatalf("explicitly excepted IPv6 protected address refused: %v", err)
	}
	for _, blocked := range []string{
		"::1", "fc00::1", "fe80::1", "ff02::1", "::",
		"::ffff:198.51.100.5", "64:ff9b::198.51.100.5", "64:ff9b:1::a00:1", "2001::1234", "2002:c000:0201::1",
	} {
		if _, err := dp.AuthorizeAddress("v6.example.com", netip.MustParseAddr(blocked)); !errors.Is(err, ErrNotPermitted) {
			t.Fatalf("invalid/unexcepted IPv6 %s allowed: %v", blocked, err)
		}
	}
}
