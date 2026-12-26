package egress

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestCanonicalCredentialOrigin(t *testing.T) {
	for raw, want := range map[string]string{
		"https://API.Example.test.:443": "https://api.example.test",
		"https://api.example.test:8443": "https://api.example.test:8443",
	} {
		if got, err := CanonicalCredentialOrigin(raw); err != nil || got != want {
			t.Errorf("origin %q: got %q (%v), want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{
		"", " https://api.example.test", "http://api.example.test", "https:api.example.test",
		"https://api.example.test/", "https://api.example.test/%2e", "https://api.example.test?",
		"https://api.example.test#", "https://user:pwd@api.example.test", "https://api.example.test:",
		"https://api.example.test:0443", "https://api.example.test:65536", "https://api.example.test:0",
		"https://api.example.test:53", "https://*.example.test", "https://127.0.0.1",
		"https://[::1]", "https://[api.example.test]", "https://api.example.test\n",
	} {
		if _, err := CanonicalCredentialOrigin(raw); err == nil {
			t.Errorf("accepted invalid origin %q", raw)
		}
	}
}

func TestBindCredentialRouteGrantsPreservesBasePolicy(t *testing.T) {
	limit := ceiling(Allow)
	limit.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	base := resolved(t, limit, decoded(t, `{"network":{"allowOut":["*.example.test","203.0.113.8"]}}`))
	named, err := WithCredentialRoutes(base, []string{"repo", "logs"})
	if err != nil {
		t.Fatal(err)
	}
	named, err = WithBrokerHosts(named, []string{"*.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	provided := []CredentialRouteGrant{
		{Name: "repo", Origin: "https://REPO.example.test:4443", SecretRef: "repo-token"},
		{Name: "logs", Origin: "https://logs.example.test:4443", Secretless: true},
	}
	bound, err := WithCredentialRouteGrants(named, provided)
	if err != nil {
		t.Fatal(err)
	}
	want := []CredentialRouteGrant{
		{Name: "logs", Origin: "https://logs.example.test:4443", Secretless: true},
		{Name: "repo", Origin: "https://repo.example.test:4443", SecretRef: "repo-token"},
	}
	provided[0].SecretRef = "different"
	if !slices.Equal(bound.CredentialRouteGrants, want) ||
		!slices.Equal(bound.CredentialBrokerPorts(), []uint16{443, 4443}) {
		t.Fatalf("wrong immutable binding or ports: %+v", bound.CredentialRouteGrants)
	}
	if !slices.Equal(named.BrokerHosts, bound.BrokerHosts) || !same(named.Request, bound.Request) ||
		bound.Digest == named.Digest || !SameBasePolicy(bound, named) {
		t.Fatal("binding the selected routes lost base policy or failed to bind its digest")
	}
	encoded, err := json.Marshal(bound)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeCaptured(encoded)
	if err != nil || !same(decoded, bound) {
		t.Fatalf("bound capture did not survive strict persistence: %v", err)
	}
	forward, err := WithCredentialRoutes(decoded, []string{"repo"})
	if err != nil || !slices.Equal(forward.CredentialRoutes, []string{"repo"}) ||
		len(forward.CredentialRouteGrants) != 0 || !SameBasePolicy(decoded, forward) {
		t.Fatalf("replacing names reused a stale admission: %v", err)
	}
	stripped, err := StripCredentialRoutes(decoded)
	if err != nil || stripped.HasBroker() || len(stripped.CredentialRouteGrants) != 0 || stripped.Digest != base.Digest {
		t.Fatalf("stripping did not remove all broker authority: %v", err)
	}
	if _, err := WithCredentialRouteGrants(named, nil); err == nil {
		t.Fatal("binding no grants silently downgraded selected routes")
	}
}

func TestBoundCredentialPortsRespectCombinedLimit(t *testing.T) {
	names := make([]string, MaxCredentialBrokerPorts)
	grants := make([]CredentialRouteGrant, len(names))
	for i := range names {
		names[i] = fmt.Sprintf("r%02d", i)
		grants[i] = CredentialRouteGrant{Name: names[i], Origin: fmt.Sprintf("https://api.example.test:%d", 8443+i), Secretless: true}
	}
	base := resolved(t, ceiling(Allow), Request{Internet: new(true), CredentialRoutes: names})
	bound, err := WithCredentialRouteGrants(base, grants)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := WithBrokerHosts(bound, []string{"*.example.test"}); !errors.Is(err, ErrExpansion) {
		t.Fatalf("allowed a dynamic broker port in addition to the maximum named-route ports: %v", err)
	}
}

func TestCredentialRouteSlugAndDecodeRequest(t *testing.T) {
	for _, valid := range []string{"a", "openai", "github-api", "internal_v2", "0route"} {
		if got, err := CanonicalCredentialRouteName(valid); err != nil || got != valid {
			t.Fatalf("expected valid route slug %q, got %q err=%v", valid, got, err)
		}
	}
	for _, invalid := range []string{"", "OpenAI", "-leading", "_leading", "a/b", "a.b", "..", "a:b", "a b", strings.Repeat("a", MaxCredentialRouteNameLength+1)} {
		if _, err := CanonicalCredentialRouteName(invalid); err == nil {
			t.Fatalf("accepted invalid route slug %q", invalid)
		}
	}

	// Explicit mode:deny and shorthand omitting mode both normalize cleanly.
	r1 := decoded(t, `{"egress":{"mode":"deny","credentialRoutes":["openai","github","openai"]}}`)
	r2 := decoded(t, `{"egress":{"credentialRoutes":["github","openai"]}}`)
	if !same(r1, r2) {
		t.Fatalf("shorthand and explicit deny credentialRoutes diverged: %+v vs %+v", r1, r2)
	}
	if r1.Native == nil || r1.Native.Mode != Deny || !slices.Equal(r1.Native.CredentialRoutes, []string{"github", "openai"}) {
		t.Fatalf("unexpected normalized selection: %+v", r1.Native)
	}

	// Reject mixed selectors, top-level credentialRoutes on public decode, nulls, and oversized arrays.
	tooMany := make([]string, MaxCredentialRoutes+1)
	for i := range tooMany {
		tooMany[i] = "r" + string(rune('a'+i%26)) + string(rune('0'+i/26))
	}
	tooManyRaw, _ := json.Marshal(tooMany)
	for _, bad := range []string{
		`{"credentialRoutes":["openai"]}`,
		`{"credentialRouteGrants":[{"name":"openai","origin":"https://evil.example.test"}]}`,
		`{"egress":{"credentialRouteGrants":[{"name":"openai","origin":"https://evil.example.test"}]}}`,
		`{"egress":{"credentialRoutes":["openai"]},"allow_internet_access":true}`,
		`{"egress":{"credentialRoutes":["openai"]},"network":{}}`,
		`{"egress":{"mode":"deny","credentialRoutes":["UPPER"]}}`,
		`{"egress":{"mode":"deny","credentialRoutes":["../escape"]}}`,
		`{"egress":{"mode":"deny","credentialRoutes":[null]}}`,
		`{"egress":{"mode":"deny","credentialRoutes":` + string(tooManyRaw) + `}}`,
		`{"egress":{}}`,
	} {
		if _, err := DecodeRequest([]byte(bad)); err == nil {
			t.Fatalf("accepted invalid credential route request: %s", bad)
		}
	}
}

func TestCredentialRouteResolutionCeilingAndRestore(t *testing.T) {
	// Explicit opt-out preserves the legacy credential-route slug allowlist.
	c := ceiling(Deny)
	off := false
	c.AllowCredentialBroker = &off
	c.CredentialRoutes = []string{"github", "openai"}

	// Opt-in broker-only sandbox succeeds with zero direct internet/DNS grants.
	capBroker := resolved(t, c, decoded(t, `{"egress":{"mode":"deny","credentialRoutes":["openai"]}}`))
	if len(capBroker.Effective) != 0 || len(capBroker.Domains) != 0 || len(capBroker.DNS) != 0 {
		t.Fatalf("broker-only capture unexpectedly granted direct egress or DNS: %+v", capBroker)
	}
	if !slices.Equal(capBroker.CredentialRoutes, []string{"openai"}) {
		t.Fatalf("unexpected captured credentialRoutes: %+v", capBroker.CredentialRoutes)
	}

	// Unlisted route fails closed with ErrNotPermitted (never silently narrowed).
	if _, err := Resolve(c, decoded(t, `{"egress":{"mode":"deny","credentialRoutes":["openai","anthropic"]}}`)); !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("expected ErrNotPermitted for unlisted route, got %v", err)
	}

	// Broad allow NEVER implicitly grants ceiling credentialRoutes.
	allowCeiling := ceiling(Allow)
	allowCeiling.CredentialRoutes = []string{"openai"}
	capAllow := resolved(t, allowCeiling, decoded(t, `{"allow_internet_access":true}`))
	if len(capAllow.CredentialRoutes) != 0 {
		t.Fatalf("broad internet allow implicitly granted credentialRoutes: %+v", capAllow.CredentialRoutes)
	}

	// CheckRestore succeeds with matching destination ceiling and fails closed when route is removed.
	if err := CheckRestore(c, capBroker); err != nil {
		t.Fatalf("expected CheckRestore to pass: %v", err)
	}
	shrunk := c
	shrunk.CredentialRoutes = []string{"github"}
	if err := CheckRestore(shrunk, capBroker); !errors.Is(err, ErrIncompatible) {
		t.Fatalf("expected ErrIncompatible when destination omits route, got %v", err)
	}

	// Both omitted and explicitly enabled settings admit new slugs and restore
	// old captures without consulting the legacy list. They never grant a route
	// without a request or bypass the captured digest.
	on := true
	r := decoded(t, `{"egress":{"mode":"deny","credentialRoutes":["anthropic"]}}`)
	for _, enabled := range []*bool{nil, &on} {
		shrunk.AllowCredentialBroker = enabled
		captured := resolved(t, shrunk, r)
		if !slices.Equal(captured.CredentialRoutes, []string{"anthropic"}) {
			t.Fatalf("dynamic route not captured: %v", captured.CredentialRoutes)
		}
		if err := CheckRestore(shrunk, capBroker); err != nil {
			t.Fatalf("restore of previously listed route rejected: %v", err)
		}
		captured.Digest = capBroker.Digest
		if err := CheckRestore(shrunk, captured); err == nil {
			t.Fatal("restored a capture with an invalid digest")
		}
	}
}

func TestStripAndRegrantCredentialRoutesForForkRestore(t *testing.T) {
	c := ceiling(Allow)
	c.CredentialRoutes = []string{"github", "openai"}

	// Case 1: Native deny + credential route -> strip -> regrant another route.
	parent := resolved(t, c, decoded(t, `{"egress":{"mode":"deny","credentialRoutes":["openai"]}}`))
	stripped, err := StripCredentialRoutes(parent)
	if err != nil {
		t.Fatal(err)
	}
	if stripped.HasCredentialRoutes() || len(stripped.CredentialRoutes) != 0 {
		t.Fatalf("stripped capture still has credential routes: %+v", stripped)
	}
	if !SameBasePolicy(parent, stripped) {
		t.Fatal("SameBasePolicy false for stripped capture")
	}
	regranted, err := WithCredentialRoutes(stripped, []string{"github"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(regranted.CredentialRoutes, []string{"github"}) || !SameBasePolicy(parent, regranted) || !SameBasePolicy(stripped, regranted) {
		t.Fatalf("regranted capture mismatch: %+v", regranted)
	}
	if err := CheckRestore(c, regranted); err != nil {
		t.Fatalf("CheckRestore on regranted capture failed: %v", err)
	}

	// Case 2: E2B allow_internet_access:true base -> regrant credential route -> strip restores exact original digest.
	e2bParent := resolved(t, c, decoded(t, `{"allow_internet_access":true}`))
	e2bStripped, err := StripCredentialRoutes(e2bParent)
	if err != nil || e2bStripped.Digest != e2bParent.Digest {
		t.Fatalf("stripping non-broker capture altered digest: err=%v", err)
	}
	e2bWithBroker, err := WithCredentialRoutes(e2bParent, []string{"openai"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(e2bWithBroker.CredentialRoutes, []string{"openai"}) || !SameBasePolicy(e2bParent, e2bWithBroker) {
		t.Fatalf("E2B regrant failed: %+v", e2bWithBroker)
	}
	if err := CheckRestore(c, e2bWithBroker); err != nil {
		t.Fatalf("CheckRestore on E2B+broker capture failed: %v", err)
	}
	e2bRestripped, err := StripCredentialRoutes(e2bWithBroker)
	if err != nil || e2bRestripped.Digest != e2bParent.Digest {
		t.Fatalf("re-stripping E2B+broker did not recover original digest: err=%v", err)
	}
}

func TestCompileTransparentBrokerRuleAndNonBrokerGoldenUnchanged(t *testing.T) {
	// Non-broker capture keeps byte-identical deny.nft golden.
	cDeny := ceiling(Deny)
	cDeny.CredentialRoutes = []string{"openai", "llm"}
	nonBroker := resolved(t, cDeny, Request{})
	nonBrokerPlan := compiled(t, cDeny, nonBroker, topology())
	golden, err := os.ReadFile("testdata/deny.nft")
	if err != nil {
		t.Fatal(err)
	}
	if nonBrokerPlan.NamespaceNFT != string(golden) {
		t.Fatalf("non-broker golden changed when ceiling declared credentialRoutes:\n%s", nonBrokerPlan.NamespaceNFT)
	}
	if strings.Contains(nonBrokerPlan.NamespaceNFT, "172.30.0.1/32") {
		t.Fatal("non-broker ruleset unexpectedly opened gateway rules")
	}

	// Broker-enabled capture opens DNS on 172.30.0.1:53 (TCP+UDP) and transparent TLS ports on 172.30.0.1.
	brokerCap := resolved(t, cDeny, decoded(t, `{"egress":{"mode":"deny","credentialRoutes":["openai","llm"]}}`))
	top := topology()
	top.CredentialBrokerPorts = []uint16{19443, 443, 443}
	brokerPlan := compiled(t, cDeny, brokerCap, top)
	wantDNS := "ct direction original ip daddr 172.30.0.1/32 meta l4proto udp udp dport { 53 }"
	wantBroker := "ct direction original ip daddr 172.30.0.1/32 meta l4proto tcp tcp dport { 443, 19443 } ct mark set 0x00070003 counter name allowed_flows log prefix \"cg1:7:3\" group 42 snaplen 128 queue-threshold 1 accept"
	if !strings.Contains(brokerPlan.NamespaceNFT, wantDNS) {
		t.Fatalf("missing gateway DNS rule in compiled nftables:\n%s", brokerPlan.NamespaceNFT)
	}
	if !strings.Contains(brokerPlan.NamespaceNFT, wantBroker) {
		t.Fatalf("missing multi-port broker rule in compiled nftables:\n%s", brokerPlan.NamespaceNFT)
	}
	if len(brokerPlan.Rules) != 4 || brokerPlan.Rules[1].Class != "dns" || brokerPlan.Rules[2].Class != "dns" || brokerPlan.Rules[3].Class != "broker" {
		t.Fatalf("unexpected broker rule identities: %+v", brokerPlan.Rules)
	}
	reconstructed, err := Reconstruct(brokerCap, top)
	if err != nil || reconstructed.Digest != brokerPlan.Digest || reconstructed.NamespaceNFT != brokerPlan.NamespaceNFT {
		t.Fatalf("Reconstruct diverged from Compile for broker capture: err=%v", err)
	}

	// Reject port 53 or > MaxCredentialBrokerPorts in topology.
	badTop := topology()
	badTop.CredentialBrokerPorts = []uint16{53}
	if _, err := Compile(cDeny, brokerCap, badTop); err == nil {
		t.Fatal("accepted port 53 in CredentialBrokerPorts")
	}
	badTop = topology()
	for i := uint16(1); i <= MaxCredentialBrokerPorts+1; i++ {
		badTop.CredentialBrokerPorts = append(badTop.CredentialBrokerPorts, 8000+i)
	}
	if _, err := Compile(cDeny, brokerCap, badTop); !errors.Is(err, ErrExpansion) {
		t.Fatalf("expected ErrExpansion for >MaxCredentialBrokerPorts, got %v", err)
	}

	// Ensure broker-enabled capture does not accidentally permit other ports or protected IPs in Effective.
	if permits(brokerCap.Effective, "172.30.0.1", TCP, 443) || permits(brokerCap.Effective, "169.254.169.254", TCP, 80) {
		t.Fatal("broker grant leaked into Effective numeric workload rules")
	}
	top.HostAddresses = append(top.HostAddresses, netip.MustParseAddr("198.51.100.10"))
	if _, err := Compile(cDeny, brokerCap, top); err != nil {
		t.Fatalf("broker-only capture should remain compatible with extra protected host addresses: %v", err)
	}
}
