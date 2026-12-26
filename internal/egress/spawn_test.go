package egress

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestCheckSpawnRequestNumeric(t *testing.T) {
	wide := ceiling(Allow)
	narrow := ceiling(Allowlist)
	narrow.Rules = []Rule{rule("203.0.113.64/26", TCP, PortRange{440, 445})}
	native := func(r ...Rule) Request { return Request{Native: &Selection{Mode: Allowlist, Rules: r}} }
	good := rule("203.0.113.64/26", TCP, PortRange{443, 443})
	for _, tc := range []struct {
		name            string
		request         Request
		cluster, claims Ceiling
		ok              bool
	}{
		{"omitted", Request{}, Ceiling{}, Ceiling{}, true},
		{"deny does not request permissions", Request{Native: &Selection{Mode: Deny}}, wide, Ceiling{}, true},
		{"absent cluster grants nothing", native(good), Ceiling{}, wide, false},
		{"absent claims grant nothing", native(good), wide, Ceiling{}, false},
		{"covered", native(good), narrow, narrow, true},
		{"cluster clips CIDR", native(rule("203.0.113.0/24", TCP, PortRange{443, 443})), narrow, wide, false},
		{"claims clip CIDR", native(rule("203.0.113.0/24", TCP, PortRange{443, 443})), wide, narrow, false},
		{"cluster clips ports", native(rule("203.0.113.64/26", TCP, PortRange{443, 450})), narrow, wide, false},
		{"claims clip ports", native(rule("203.0.113.64/26", TCP, PortRange{443, 450})), wide, narrow, false},
		{"mixed approved and dropped rules", native(good, rule("192.0.2.0/24", UDP, PortRange{443, 443})), narrow, wide, false},
		{"legacy CIDR implies both protocols and all workload ports", Request{AllowOut: []netip.Prefix{good.CIDR}}, wide, narrow, false},
		{"legacy CIDR excludes unrequested resolver ports", Request{AllowOut: []netip.Prefix{good.CIDR}}, wide, wide, true},
		{"native port 53 outside pins", native(good, rule("192.0.2.53/32", UDP, PortRange{53, 53})), wide, wide, false},
		{"explicit invalid address is not silently omitted", native(good, Rule{CIDR: InvalidPrefixes()[0], Protocol: TCP, Ports: []PortRange{{443, 443}}}), wide, wide, false},
		{"native internet cannot fall back to cluster allowlist", Request{Native: &Selection{Mode: Allow}}, narrow, wide, false},
		{"legacy internet cannot fall back to claims allowlist", Request{Internet: new(true)}, wide, narrow, false},
		{"broad internet uses standard workload exclusions", Request{Internet: new(true)}, wide, wide, true},
		{"IPv6 grant is not implicitly stripped from explicit allowlist", native(good, rule("2001:db8::/32", TCP, PortRange{443, 443})), wide, wide, false},
	} {
		t.Run(tc.name, func(t *testing.T) { requireSpawnEgress(t, tc.ok, CheckSpawnRequest(tc.request, tc.cluster, tc.claims)) })
	}

	protected := wide
	protected.Protected = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	legacy := Request{Internet: new(true), DenyOut: protected.Protected}
	requireSpawnEgress(t, false, CheckSpawnRequest(Request{Internet: legacy.Internet}, wide, protected))
	requireSpawnEgress(t, true, CheckSpawnRequest(legacy, wide, protected))
	legacy.AllowOut = []netip.Prefix{good.CIDR}
	requireSpawnEgress(t, false, CheckSpawnRequest(legacy, wide, protected))
	// A protection held by the enforcing cluster remains an exclusion for a
	// general Internet selector; a positive rule for the same CIDR is refused.
	requireSpawnEgress(t, true, CheckSpawnRequest(Request{Internet: legacy.Internet}, protected, wide))
	requireSpawnEgress(t, false, CheckSpawnRequest(native(good), protected, wide))
}

func TestCheckSpawnRequestDNSDomainsAndExceptions(t *testing.T) {
	wide := ceiling(Allow)
	wide.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	cap := ceiling(Allowlist)
	cap.DNSServers = wide.DNSServers
	cap.Domains = []DomainRule{{"*.example.com", TCP, []PortRange{{440, 445}}}}
	selectDomain := func(name string, ports PortRange) Request {
		return Request{Native: &Selection{Mode: Allowlist, Domains: []DomainRule{{name, TCP, []PortRange{ports}}}}}
	}
	one := selectDomain("api.example.com", PortRange{443, 443})
	for _, tc := range []struct {
		name            string
		request         Request
		cluster, claims Ceiling
		ok              bool
	}{
		{"exact subdomain", one, wide, cap, true},
		{"narrow wildcard", selectDomain("*.api.example.com", PortRange{443, 443}), wide, cap, true},
		{"wildcard does not grant apex", selectDomain("example.com", PortRange{443, 443}), wide, cap, false},
		{"base wildcard is not covered by a single intersection", selectDomain("*.example.com", PortRange{443, 443}), Ceiling{Version: SchemaVersion, Mode: Allowlist, Domains: one.Native.Domains, DNSServers: cap.DNSServers}, cap, false},
		{"cluster clips domain ports", selectDomain("api.example.com", PortRange{443, 450}), cap, wide, false},
		{"claims clip domain ports", selectDomain("api.example.com", PortRange{443, 450}), wide, cap, false},
		{"legacy wildcard all workload ports", Request{AllowDomains: []string{"*.example.com"}}, wide, cap, false},
		{"legacy wildcard on open Internet uses pinned DNS", Request{AllowDomains: []string{"*.example.com"}}, wide, wide, true},
		{"explicit domain DNS is not a resolver pin", selectDomain("api.example.com", PortRange{53, 53}), wide, wide, false},
		{"unrestricted Internet cannot respect domain deny", Request{Internet: new(true), DenyDomains: []string{"example.com"}}, wide, wide, false},
		{"domain requires a configured resolver", one, ceiling(Allow), cap, false},
		{"domain cannot acquire undelegated resolver", one, wide, ceiling(Allow), false},
		{"deny has no implicit resolver", Request{}, wide, Ceiling{}, true},
		{"explicit pinned DNS port", Request{Native: &Selection{Mode: Allowlist, Rules: []Rule{rule("192.0.2.53/32", UDP, PortRange{53, 53})}}}, wide, cap, true},
	} {
		t.Run(tc.name, func(t *testing.T) { requireSpawnEgress(t, tc.ok, CheckSpawnRequest(tc.request, tc.cluster, tc.claims)) })
	}

	protected := wide
	protected.Protected = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	protected.ProtectedAllow = []Rule{rule("203.0.113.1/32", TCP, PortRange{443, 444})}
	inside := Request{Native: &Selection{Mode: Allowlist, Rules: []Rule{rule("203.0.113.1/32", TCP, PortRange{443, 443})}}}
	withoutException := protected
	withoutException.ProtectedAllow = nil
	requireSpawnEgress(t, true, CheckSpawnRequest(inside, protected, protected))
	requireSpawnEgress(t, false, CheckSpawnRequest(inside, protected, withoutException))
	requireSpawnEgress(t, false, CheckSpawnRequest(inside, protected, wide))
	requireSpawnEgress(t, false, CheckSpawnRequest(one, protected, wide))
	requireSpawnEgress(t, false, CheckSpawnRequest(one, wide, protected))
	requireSpawnEgress(t, true, CheckSpawnRequest(one, protected, protected))
	requireSpawnEgress(t, false, CheckSpawnRequest(one, protected, withoutException))
	requireSpawnEgress(t, true, CheckSpawnRequest(one, withoutException, protected))
	denied := Request{AllowDomains: []string{"api.example.com"}, DenyOut: protected.Protected}
	requireSpawnEgress(t, true, CheckSpawnRequest(denied, wide, protected))

	actual := resolved(t, wide, one)
	requireSpawnEgress(t, true, CheckSpawnCaptured(cap, actual))
	requireSpawnEgress(t, false, CheckSpawnCaptured(protected, actual))
	requireSpawnEgress(t, true, CheckSpawnCaptured(protected, resolved(t, protected, one)))
	requireSpawnEgress(t, true, CheckSpawnCaptured(protected, resolved(t, wide, denied)))

	ipv6 := wide
	ipv6.IPv6.Enabled = true
	requireSpawnEgress(t, false, CheckSpawnRequest(one, ipv6, cap))
	requireSpawnEgress(t, false, CheckSpawnCaptured(cap, resolved(t, ipv6, one)))
	v4Only := Request{Native: &Selection{Mode: Allowlist, Rules: []Rule{rule("198.51.100.0/24", TCP, PortRange{443, 443})}}}
	requireSpawnEgress(t, true, CheckSpawnRequest(v4Only, ipv6, wide))
	requireSpawnEgress(t, true, CheckSpawnCaptured(wide, resolved(t, ipv6, v4Only)))
}

func TestCheckSpawnRequestCredentialAndInfrastructureAuthority(t *testing.T) {
	oneRoute := ceiling(Deny)
	oneRoute.CredentialRoutes = []string{"example-api"}
	open := ceiling(Deny)
	open.AllowCredentialBroker = new(true)
	r := Request{Native: &Selection{Mode: Deny, CredentialRoutes: []string{"example-api"}}}
	requireSpawnEgress(t, true, CheckSpawnRequest(r, open, oneRoute))
	requireSpawnEgress(t, true, CheckSpawnRequest(r, oneRoute, open))
	requireSpawnEgress(t, false, CheckSpawnRequest(r, ceiling(Deny), open))
	requireSpawnEgress(t, false, CheckSpawnRequest(r, open, Ceiling{}))
	requireSpawnEgress(t, false, CheckSpawnCaptured(Ceiling{}, resolved(t, open, r)))
	r.Native.CredentialRoutes = append(r.Native.CredentialRoutes, "example-registry")
	requireSpawnEgress(t, false, CheckSpawnRequest(r, open, oneRoute))
	requireSpawnEgress(t, false, CheckSpawnRequest(r, oneRoute, open))
	pin := rule("192.0.2.8/32", TCP, PortRange{2049, 2049})
	storage := ceiling(Deny)
	storage.Infrastructure = []Rule{pin}
	r = Request{Infrastructure: []Rule{pin}}
	requireSpawnEgress(t, true, CheckSpawnRequest(r, storage, storage))
	requireSpawnEgress(t, false, CheckSpawnRequest(r, storage, Ceiling{}))
}

func TestIntersectSpawnCeilingsPartialGrants(t *testing.T) {
	parent, child := ceiling(Allowlist), ceiling(Allowlist)
	parent.IPv6.Enabled = true
	parent.Rules = []Rule{rule("198.51.100.0/24", TCP, PortRange{400, 450}), rule("2001:db8::/32", TCP, PortRange{443, 443})}
	child.Rules = []Rule{rule("198.51.100.0/25", TCP, PortRange{443, 500}), rule("203.0.113.0/24", TCP, PortRange{443, 443})}
	parent.Domains = []DomainRule{{"*.example.com", TCP, []PortRange{{400, 450}}}}
	child.Domains = []DomainRule{{"*.api.example.com", TCP, []PortRange{{443, 500}}}, {"example.com", TCP, []PortRange{{443, 443}}}}
	parent.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("192.0.2.54")}
	child.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("192.0.2.55")}
	parent.Protected = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}
	child.Protected = []netip.Prefix{netip.MustParsePrefix("198.51.100.127/32")}
	parent.ProtectedAllow = []Rule{rule("192.0.2.1/32", TCP, PortRange{7000, 8000})}
	child.ProtectedAllow = []Rule{rule("192.0.2.0/31", TCP, PortRange{7800, 8800})}
	parent.CredentialRoutes = []string{"example-api", "example-registry"}
	child.CredentialRoutes = []string{"example-api", "example-storage"}
	parent.Infrastructure = []Rule{rule("192.0.2.8/32", TCP, PortRange{2000, 3000})}
	child.Infrastructure = []Rule{rule("192.0.2.8/32", TCP, PortRange{2500, 3500})}
	bound := intersectSpawnForTest(t, parent, child)
	want := Ceiling{
		Version: SchemaVersion, Mode: Allowlist, AllowCredentialBroker: new(false),
		Rules:            []Rule{rule("198.51.100.0/25", TCP, PortRange{443, 450})},
		Domains:          []DomainRule{{"*.api.example.com", TCP, []PortRange{{443, 450}}}},
		DNSServers:       parent.DNSServers[:1],
		Protected:        []netip.Prefix{parent.Protected[0], child.Protected[0]},
		ProtectedAllow:   []Rule{rule("192.0.2.1/32", TCP, PortRange{7800, 8000})},
		CredentialRoutes: []string{"example-api"},
		Infrastructure:   []Rule{rule("192.0.2.8/32", TCP, PortRange{2500, 3000})},
	}
	if !same(bound, want) || !same(bound, intersectSpawnForTest(t, child, parent)) {
		t.Fatalf("intersection = %+v, want %+v", bound, want)
	}
	_, grants, err := InspectCeiling(bound)
	if err != nil {
		t.Fatal(err)
	}
	if !permits(grants, "198.51.100.100", TCP, 450) || permits(grants, "198.51.100.127", TCP, 450) || permits(grants, "198.51.100.100", TCP, 451) || permits(grants, "198.51.100.128", TCP, 450) {
		t.Fatal("effective intersection either stripped a shared grant or carried a one-sided grant")
	}
}

func TestIntersectSpawnCeilingsDenyAndExclusionsSurviveWire(t *testing.T) {
	wide := ceiling(Allow)
	wide.IPv6.Enabled = true
	wide.AllowCredentialBroker = new(true)
	wide.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("192.0.2.54")}
	curbed := ceiling(Allow)
	curbed.CredentialRoutes = []string{"example-api"}
	curbed.DNSServers = wide.DNSServers
	curbed.Protected = []netip.Prefix{netip.MustParsePrefix("192.0.2.54/32")}
	curbed.ProtectedAllow = []Rule{rule("192.0.2.54/32", TCP, PortRange{53, 53}), rule("192.0.2.54/32", UDP, PortRange{53, 53})}
	curbed.slotIsolation = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	got := intersectSpawnForTest(t, wide, curbed)
	if got.Mode != Allow || got.IPv6.Enabled || spawnBrokerOpen(got) || !slices.Equal(got.CredentialRoutes, curbed.CredentialRoutes) || !slices.Equal(got.DNSServers, wide.DNSServers[:1]) {
		t.Fatalf("intersection carried one-sided Internet, IPv6, route, or resolver authority: %+v", got)
	}
	wire, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := DecodeCeiling(wire)
	if err != nil {
		t.Fatal(err)
	}
	_, grants, err := InspectCeiling(restored)
	if err != nil {
		t.Fatal(err)
	}
	if permits(grants, "198.51.100.8", TCP, 443) || permits(grants, "192.0.2.54", UDP, 53) || !permits(grants, "192.0.2.53", UDP, 53) || !permits(grants, "203.0.113.8", TCP, 443) {
		t.Fatal("wire round trip lost a restriction or a common grant")
	}
	if got := intersectSpawnForTest(t, wide, Ceiling{}); got.Mode != Deny || spawnBrokerOpen(got) || got.AllowCredentialBroker == nil || len(got.DNSServers)+len(got.CredentialRoutes) != 0 {
		t.Fatalf("zero ceiling delegated permissions: %+v", got)
	}
	if _, err := IntersectSpawnCeilings(wide, Ceiling{Mode: Allow}); err == nil {
		t.Fatal("invalid declaration was treated as an omitted bound")
	}
}

func requireSpawnEgress(t *testing.T, ok bool, err error) {
	t.Helper()
	if ok && err != nil || !ok && !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("permission should be %t, got %v", ok, err)
	}
}

func intersectSpawnForTest(t *testing.T, parent, child Ceiling) Ceiling {
	t.Helper()
	got, err := IntersectSpawnCeilings(parent, child)
	if err != nil {
		t.Fatal(err)
	}
	return got
}
