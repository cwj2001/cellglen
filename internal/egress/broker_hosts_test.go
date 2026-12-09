package egress

import (
	"net/netip"
	"testing"
)

func TestBrokerHostsEnforceRootCeilingAndAllTraffic(t *testing.T) {
	// 1. Narrow Allowlist ceiling (single IP 203.0.113.10/32:443, zero domains)
	//    MUST NOT permit arbitrary dynamic BrokerHosts even if allow_internet_access:true!
	narrow := Ceiling{
		Version: SchemaVersion,
		Mode:    Allowlist,
		Rules: []Rule{{
			CIDR:     netip.MustParsePrefix("203.0.113.10/32"),
			Protocol: TCP,
			Ports:    []PortRange{{443, 443}},
		}},
		DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
	}
	allowNet := true
	capNarrow, err := Resolve(narrow, Request{Internet: &allowNet})
	if err != nil {
		t.Fatalf("Resolve narrow failed: %v", err)
	}
	if _, err := WithBrokerHosts(capNarrow, []string{"arbitrary.example.com"}); err == nil {
		t.Fatal("WithBrokerHosts bypassed narrow root Allowlist ceiling")
	}

	// 2. Root Allow ceiling with E2B ALL_TRAFFIC (allowOut: ["0.0.0.0/0"])
	//    MUST permit dynamic BrokerHosts, and CheckRestore under narrow Allowlist MUST reject it.
	wide := Ceiling{
		Version:    SchemaVersion,
		Mode:       Allow,
		DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
	}
	capAllTraffic, err := Resolve(wide, Request{
		NetworkPresent: true,
		AllowOut:       []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
	})
	if err != nil {
		t.Fatalf("Resolve ALL_TRAFFIC failed: %v", err)
	}
	capWithHost, err := WithBrokerHosts(capAllTraffic, []string{"api.openai.com"})
	if err != nil {
		t.Fatalf("WithBrokerHosts on ALL_TRAFFIC failed: %v", err)
	}
	if err := CheckRestore(wide, capWithHost); err != nil {
		t.Fatalf("CheckRestore on Allow ceiling failed: %v", err)
	}
	if err := CheckRestore(narrow, capWithHost); err == nil {
		t.Fatal("CheckRestore unexpectedly accepted broad BrokerHosts under narrow Allowlist ceiling")
	}

	// 3. DomainDenied precedence: narrower deny beats broader wildcard allow;
	//    even narrower allow overrides broader deny.
	domains := []DomainRule{
		{Domain: "*.example.com", Protocol: TCP, Ports: []PortRange{{443, 443}}},
		{Domain: "ok.blocked.example.com", Protocol: TCP, Ports: []PortRange{{443, 443}}},
	}
	denies := []string{"*.blocked.example.com", "bad.example.com"}
	if !DomainDenied("bad.example.com", domains, denies) {
		t.Fatal("expected bad.example.com denied")
	}
	if !DomainDenied("sub.blocked.example.com", domains, denies) {
		t.Fatal("expected sub.blocked.example.com denied")
	}
	if DomainDenied("ok.blocked.example.com", domains, denies) {
		t.Fatal("expected more-specific allow ok.blocked.example.com to override broader deny")
	}
	if DomainDenied("good.example.com", domains, denies) {
		t.Fatal("expected good.example.com allowed")
	}
}
