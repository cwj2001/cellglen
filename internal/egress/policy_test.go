package egress

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func rule(cidr string, protocol Protocol, ps ...PortRange) Rule {
	return Rule{netip.MustParsePrefix(cidr), protocol, ps}
}

func ceiling(mode Mode) Ceiling { return Ceiling{Version: SchemaVersion, Mode: mode} }
func decoded(t *testing.T, s string) Request {
	t.Helper()
	r, err := DecodeRequest([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func resolved(t *testing.T, c Ceiling, r Request) Captured {
	t.Helper()
	got, err := Resolve(c, r)
	if err != nil {
		t.Fatal(err)
	}
	return got
}
func permits(rs []Rule, ip string, proto Protocol, port uint16) bool {
	a := netip.MustParseAddr(ip).Unmap()
	for _, r := range rs {
		if r.Protocol == proto && r.CIDR.Contains(a) {
			for _, p := range r.Ports {
				if p[0] <= port && port <= p[1] {
					return true
				}
			}
		}
	}
	return false
}

func TestRequestPrecedenceAndDefaults(t *testing.T) {
	for _, tc := range []struct {
		name, wire              string
		public, allowed, denied bool
	}{
		{"absent", `{}`, false, false, false},
		{"false", `{"allow_internet_access":false}`, false, false, false},
		{"true", `{"allow_internet_access":true}`, true, true, true},
		{"empty network", `{"network":{}}`, false, false, false},
		{"empty allow", `{"network":{"allowOut":[]}}`, false, false, false},
		{"deny does not enable", `{"network":{"denyOut":["203.0.113.0/24"]}}`, false, false, false},
		{"allow without boolean", `{"network":{"allowOut":["198.51.100.0/24"]}}`, false, true, false},
		{"false explicit allow", `{"allow_internet_access":false,"network":{"allowOut":["198.51.100.0/24"]}}`, false, true, false},
		{"allow overrides deny", `{"allow_internet_access":true,"network":{"denyOut":["198.51.100.0/24","203.0.113.0/24"],"allowOut":["198.51.100.7"]}}`, true, true, false},
		{"native deny", `{"egress":{"mode":"deny"}}`, false, false, false},
		{"native allow", `{"egress":{"mode":"allow"}}`, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := resolved(t, ceiling(Allow), decoded(t, tc.wire))
			for _, check := range []struct {
				ip   string
				want bool
			}{{"192.0.2.8", tc.public}, {"198.51.100.7", tc.allowed}, {"203.0.113.8", tc.denied}} {
				for _, proto := range []Protocol{TCP, UDP} {
					if actual := permits(got.Effective, check.ip, proto, 443); actual != check.want {
						t.Fatalf("%s %s permission=%v want %v", check.ip, proto, actual, check.want)
					}
				}
			}
		})
	}
}

func TestCeilingIntersectionAndEmptyRefusal(t *testing.T) {
	c := ceiling(Allowlist)
	c.Rules = []Rule{rule("203.0.113.64/26", TCP, PortRange{440, 445})}
	req := decoded(t, `{"egress":{"mode":"allowlist","rules":[{"cidr":"203.0.113.0/24","protocol":"tcp","ports":[[443,450]]}]}}`)
	got := resolved(t, c, req)
	want := []Rule{rule("203.0.113.64/26", TCP, PortRange{443, 445})}
	if !same(got.Effective, want) {
		t.Fatalf("intersection=%v", got.Effective)
	}
	for _, input := range []Request{{Internet: new(true)}, {AllowOut: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}} {
		if _, err := Resolve(ceiling(Deny), input); !errors.Is(err, ErrNotPermitted) {
			t.Fatalf("empty intersection: %v", err)
		}
	}
	if _, err := Resolve(c, Request{AllowOut: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}); !errors.Is(err, ErrNotPermitted) {
		t.Fatal(err)
	}
	denied := resolved(t, c, Request{})
	if len(denied.Effective) != 0 || len(denied.DNS) != 0 {
		t.Fatal("omission enabled egress")
	}
}

func TestProtectedAndInvalidDestinations(t *testing.T) {
	c := ceiling(Allow)
	c.IPv6.Enabled = true
	c.Protected = []netip.Prefix{netip.MustParsePrefix("198.51.100.12/32"), netip.MustParsePrefix("2001:db8:42::/64")}
	got := resolved(t, c, Request{Internet: new(true)})
	protected := []string{"10.0.0.1", "172.16.0.1", "192.168.0.1", "127.0.0.1", "169.254.169.254", "100.64.0.1", "10.200.1.2", "172.30.0.1", "198.51.100.12", "::1", "fd00:ec2::254", "fc00::1", "fe80::1", "2001:db8:42::1"}
	invalid := []string{"0.0.0.0", "0.1.2.3", "224.0.0.1", "255.255.255.255", "::", "ff02::1", "100::1", "64:ff9b::a00:1", "64:ff9b:1::a00:1", "2001::1234", "2002:a00:1::1"}
	for _, ip := range append(protected, invalid...) {
		for _, proto := range []Protocol{TCP, UDP} {
			if permits(got.Effective, ip, proto, 443) {
				t.Fatalf("protected/invalid address allowed: %s", ip)
			}
		}
	}
	for _, ip := range []string{"192.0.2.1", "203.0.113.255", "2001:db8:43::1"} {
		if !permits(got.Effective, ip, TCP, 443) {
			t.Fatalf("public address refused: %s", ip)
		}
	}
	c.ProtectedAllow = []Rule{rule("10.42.7.8/32", TCP, PortRange{8443, 8443}), rule("fd00:ec2::254/128", UDP, PortRange{1234, 1234})}
	got = resolved(t, c, Request{Internet: new(true)})
	for _, tc := range []struct {
		ip    string
		proto Protocol
		port  uint16
		want  bool
	}{
		{"10.42.7.8", TCP, 8443, true}, {"10.42.7.8", UDP, 8443, false}, {"10.42.7.8", TCP, 8444, false}, {"10.42.7.9", TCP, 8443, false},
		{"fd00:ec2::254", UDP, 1234, true}, {"fd00:ec2::254", TCP, 1234, false},
	} {
		if permits(got.Effective, tc.ip, tc.proto, tc.port) != tc.want {
			t.Fatalf("exception mismatch: %+v", tc)
		}
	}
	for _, cidr := range []string{"0.0.0.0/0", "::/0"} {
		c.ProtectedAllow = []Rule{rule(cidr, TCP, PortRange{1, 65535})}
		if _, err := Resolve(c, Request{}); err == nil {
			t.Fatal("catch-all protected grant")
		}
	}
	c.ProtectedAllow = []Rule{rule("224.0.0.1/32", TCP, PortRange{443, 443})}
	got = resolved(t, c, Request{Internet: new(true)})
	if permits(got.Effective, "224.0.0.1", TCP, 443) {
		t.Fatal("exception bypassed invalid destination guard")
	}
	// protectedAllow is itself a grant on allowlist nodes; no duplicate ordinary
	// rule is required, but a caller must still select it.
	c = ceiling(Allowlist)
	c.ProtectedAllow = []Rule{rule("10.42.7.8/32", TCP, PortRange{8443, 8443})}
	got = resolved(t, c, Request{AllowOut: []netip.Prefix{netip.MustParsePrefix("10.42.7.8/32")}})
	if !permits(got.Effective, "10.42.7.8", TCP, 8443) {
		t.Fatal("protected exception was not a grant")
	}
	if len(resolved(t, c, Request{}).Effective) != 0 {
		t.Fatal("operator exception enabled omitted request")
	}
}

func TestDNSAndTrustedInfrastructure(t *testing.T) {
	c := ceiling(Allowlist)
	c.Rules = []Rule{rule("203.0.113.0/24", TCP, PortRange{443, 443})}
	c.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	got := resolved(t, c, Request{Internet: new(true)})
	if len(got.DNS) != 2 || !permits(got.DNS, "192.0.2.53", TCP, 53) || !permits(got.DNS, "192.0.2.53", UDP, 53) || permits(got.DNS, "192.0.2.54", UDP, 53) {
		t.Fatal("DNS not an exact TCP/UDP exception")
	}
	if len(resolved(t, c, Request{}).DNS) > 0 {
		t.Fatal("deny enabled DNS")
	}
	c.DNSServers = []netip.Addr{netip.MustParseAddr("10.0.0.53")}
	if _, err := Resolve(c, Request{Internet: new(true)}); err == nil {
		t.Fatal("private DNS bypassed exception ceiling")
	}
	c.ProtectedAllow = []Rule{rule("10.0.0.53/32", TCP, PortRange{53, 53}), rule("10.0.0.53/32", UDP, PortRange{53, 53})}
	got = resolved(t, c, Request{Internet: new(true)})
	if len(got.DNS) != 2 {
		t.Fatal("private DNS exception missing")
	}
	c = ceiling(Deny)
	c.Infrastructure = []Rule{rule("10.0.0.9/32", TCP, PortRange{443, 443})}
	r := Request{Infrastructure: slices.Clone(c.Infrastructure)}
	got = resolved(t, c, r)
	if len(got.Effective) != 0 || !permits(got.Infrastructure, "10.0.0.9", TCP, 443) || len(got.DNS) != 0 {
		t.Fatal("storage-only deny semantics changed")
	}
	r.Infrastructure = []Rule{rule("10.0.0.10/32", TCP, PortRange{443, 443})}
	if _, err := Resolve(c, r); err == nil {
		t.Fatal("storage exceeded root ceiling")
	}
	r.Infrastructure = []Rule{rule("10.0.0.0/24", TCP, PortRange{443, 443})}
	if _, err := Resolve(c, r); err == nil {
		t.Fatal("nonexact selected infrastructure")
	}
}

func TestIPv6DisabledAndMappedIPv4(t *testing.T) {
	c := ceiling(Allow)
	if _, err := Resolve(c, decoded(t, `{"network":{"allowOut":["2001:db8::1"]}}`)); !errors.Is(err, ErrNotPermitted) {
		t.Fatal(err)
	}
	got := resolved(t, c, decoded(t, `{"network":{"allowOut":["::ffff:203.0.113.9/128","203.0.113.9"]}}`))
	if len(got.Request.AllowOut) != 1 || got.Request.AllowOut[0] != netip.MustParsePrefix("203.0.113.9/32") {
		t.Fatalf("mapped normalization=%v", got.Request.AllowOut)
	}
	if !permits(got.Effective, "203.0.113.9", TCP, 443) {
		t.Fatal("mapped IPv4 grant missing")
	}
	c.IPv6.Enabled = true
	got = resolved(t, c, decoded(t, `{"network":{"allowOut":["2001:db8::1234/64"]}}`))
	if !permits(got.Effective, "2001:db8::9", UDP, 443) || permits(got.Effective, "2001:db8:1::9", UDP, 443) {
		t.Fatal("IPv6 CIDR mismatch")
	}
}

func TestCaptureCanonicalIdentityAndRestore(t *testing.T) {
	c := ceiling(Allowlist)
	c.Rules = []Rule{rule("203.0.113.0/24", TCP, PortRange{440, 443}, PortRange{444, 450})}
	got := resolved(t, c, Request{Internet: new(true)})
	equivalent := c
	equivalent.Rules = []Rule{rule("203.0.113.128/25", TCP, PortRange{440, 450}), rule("203.0.113.0/25", TCP, PortRange{440, 450})}
	other := resolved(t, equivalent, Request{Internet: new(true)})
	if got.Digest != other.Digest {
		t.Fatal("equivalent split ceiling changed identity")
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	roundtrip, err := DecodeCaptured(encoded)
	if err != nil || !same(got, roundtrip) {
		t.Fatalf("roundtrip: %v", err)
	}
	if err = CheckRestore(ceiling(Allow), got); err != nil {
		t.Fatal(err)
	}
	smaller := c
	smaller.Rules = []Rule{rule("203.0.113.0/24", TCP, PortRange{443, 443})}
	if err = CheckRestore(smaller, got); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("incompatible restore=%v", err)
	}
	if !same(got, roundtrip) {
		t.Fatal("restore mutated captured value")
	}
	tampered := roundtrip
	tampered.CeilingDigest = strings.Repeat("0", 64)
	if err = ValidateCaptured(tampered); err == nil {
		t.Fatal("tampered digest accepted")
	}
	tampered = roundtrip
	tampered.Version++
	if err = ValidateCaptured(tampered); err == nil {
		t.Fatal("future version accepted")
	}
	// Recomputed hashes do not excuse a noncanonical encoding.
	tampered = roundtrip
	tampered.Effective = append(slices.Clone(roundtrip.Effective), roundtrip.Effective[0])
	tampered.Digest = ""
	tampered.Digest = digest(tampered)
	if err = ValidateCaptured(tampered); err == nil {
		t.Fatal("noncanonical capture accepted")
	}
	// Recomputed hashes do not turn a request for one destination into another.
	tampered = roundtrip
	tampered.Effective = []Rule{rule("192.0.2.0/24", TCP, PortRange{443, 443})}
	tampered.Request = decoded(t, `{"network":{"allowOut":["203.0.113.0/24"]}}`)
	tampered.Digest = ""
	tampered.Digest = digest(tampered)
	if err = ValidateCaptured(tampered); err == nil {
		t.Fatal("effective exceeded original request")
	}
}

func TestRestoreDNSInfrastructureAndProtectedCompatibility(t *testing.T) {
	c := ceiling(Allow)
	c.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	c.ProtectedAllow = []Rule{rule("10.0.0.1/32", TCP, PortRange{8443, 8443})}
	c.Infrastructure = []Rule{rule("10.0.0.2/32", TCP, PortRange{443, 443})}
	got := resolved(t, c, Request{Internet: new(true), Infrastructure: c.Infrastructure})
	for _, change := range []func(*Ceiling){func(c *Ceiling) { c.DNSServers = nil }, func(c *Ceiling) { c.ProtectedAllow = nil }, func(c *Ceiling) { c.Infrastructure = nil }, func(c *Ceiling) { c.Protected = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")} }} {
		next := c
		change(&next)
		if err := CheckRestore(next, got); !errors.Is(err, ErrIncompatible) {
			t.Fatalf("restore must refuse: %v", err)
		}
	}
	v6 := c
	v6.IPv6.Enabled = true
	captured := resolved(t, v6, Request{})
	if err := CheckRestore(c, captured); !errors.Is(err, ErrIncompatible) {
		t.Fatal("IPv6 config loss accepted")
	}
}

func TestResolutionDoesNotAliasInputs(t *testing.T) {
	c := ceiling(Allowlist)
	c.Rules = []Rule{rule("203.0.113.0/24", TCP, PortRange{443, 443})}
	r := Request{Internet: new(true)}
	got := resolved(t, c, r)
	before, _ := json.Marshal(got)
	c.Rules[0].Ports[0][0] = 1
	*r.Internet = false
	after, _ := json.Marshal(got)
	if string(before) != string(after) {
		t.Fatal("capture aliases mutable input")
	}
}

func TestAdjacentResolverAndStoragePinsKeepExactIdentities(t *testing.T) {
	c := ceiling(Allow)
	c.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.52"), netip.MustParseAddr("192.0.2.53")}
	c.Infrastructure = []Rule{rule("10.0.0.8/32", TCP, PortRange{443, 443}), rule("10.0.0.9/32", TCP, PortRange{443, 443})}
	got := resolved(t, c, Request{Internet: new(true), Infrastructure: c.Infrastructure})
	if len(got.DNS) != 4 || len(got.Infrastructure) != 2 {
		t.Fatalf("adjacent pins were collapsed: DNS=%v storage=%v", got.DNS, got.Infrastructure)
	}
	for _, rs := range [][]Rule{got.DNS, got.Infrastructure} {
		for _, r := range rs {
			if r.CIDR.Bits() != r.CIDR.Addr().BitLen() {
				t.Fatalf("nonexact endpoint: %v", r)
			}
		}
	}
	if err := CheckRestore(c, got); err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(got)
	if _, err := DecodeCaptured(encoded); err != nil {
		t.Fatal(err)
	}
}

func TestBroadAllowDoesNotAuthorizeAlternateResolvers(t *testing.T) {
	c := ceiling(Allow)
	c.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	captured := resolved(t, c, Request{Internet: new(true)})
	for _, protocol := range []Protocol{TCP, UDP} {
		if permits(captured.Effective, "192.0.2.54", protocol, 53) || permits(captured.DNS, "192.0.2.54", protocol, 53) {
			t.Fatal("broad workload allow created an any-destination DNS grant")
		}
		if !permits(captured.DNS, "192.0.2.53", protocol, 53) || !permits(captured.Effective, "192.0.2.54", protocol, 443) {
			t.Fatal("resolver restriction removed unrelated permitted traffic")
		}
	}
}

func TestExplicitDNSSelectionRemainsBounded(t *testing.T) {
	c := ceiling(Allow)
	c.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	request := Request{Native: &Selection{Mode: Allowlist, Rules: []Rule{rule("192.0.2.53/32", UDP, PortRange{53, 53})}}}
	captured := resolved(t, c, request)
	if !permits(captured.Effective, "192.0.2.53", UDP, 53) || !permits(captured.DNS, "192.0.2.53", TCP, 53) {
		t.Fatal("explicit selected resolver was removed from effective permission")
	}
	request.Native.Rules = []Rule{rule("192.0.2.54/32", UDP, PortRange{53, 53})}
	if _, err := Resolve(c, request); !errors.Is(err, ErrNotPermitted) {
		t.Fatal("alternate resolver selection did not refuse", err)
	}
	c.DNSServers = nil
	captured = resolved(t, c, Request{Internet: new(true)})
	if permits(captured.Effective, "192.0.2.53", UDP, 53) || len(captured.DNS) != 0 {
		t.Fatal("omitted resolvers implicitly granted DNS")
	}
}
