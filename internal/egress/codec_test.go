package egress

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestDecodeRequestRejectsUnsupportedAndAmbiguousInputs(t *testing.T) {
	for _, input := range []string{
		`null`, `[]`, `true`, `{} {}`, `{"unknown":1}`,
		`{"allow_internet_access":null}`, `{"allow_internet_access":1}`, `{"Allow_Internet_Access":true}`,
		`{"network":null}`, `{"network":[]}`, `{"network":{"allowOut":null}}`, `{"network":{"allowOut":[null]}}`,
		`{"network":{"allowOut":["*.com"]}}`, `{"network":{"allowOut":["*"]}}`, `{"network":{"allowOut":["localhost"]}}`,
		`{"network":{"allowOut":["https://example.com"]}}`, `{"network":{"allowOut":["example.com:443"]}}`,
		`{"network":{"allowOut":["256.0.0.1"]}}`, `{"network":{"allowOut":["-bad.example.com"]}}`,
		`{"network":{"denyOut":["https://203.0.113.1"]}}`, `{"network":{"allowOut":["203.0.113.1:443"]}}`,
		`{"network":{"allowOut":["fe80::1%tap0"]}}`, `{"network":{"allowOut":["::ffff:203.0.113.1/80"]}}`,
		`{"network":{"allowOut":["203.0.113.1/33"]}}`, `{"network":{"AllowOut":["203.0.113.1"]}}`,
		`{"network":{"allowPublicTraffic":true}}`, `{"network":{"egressProxy":{}}}`, `{"network":{"maskRequestHost":true}}`,
		`{"network":{"httpsPorts":[443]}}`, `{"network":{"rules":[]}}`,
		`{"network":{"allowOut":[],"allowOut":["203.0.113.1"]}}`,
		`{"network":{"allowOut":[],"\u0061llowOut":["203.0.113.1"]}}`,
		`{"allow_internet_access":true,"allow_internet_access":false}`,
		`{"egress":null}`, `{"egress":{"mode":"allow"},"network":{}}`,
		`{"egress":{"mode":"allow"},"allow_internet_access":false}`,
		`{"egress":{"mode":"deny","rules":[{"cidr":"203.0.113.0/24","protocol":"tcp","ports":[[443,443]]}]}}`,
		`{"egress":{"mode":"allowlist","rules":[{"cidr":"203.0.113.0/24","protocol":"icmp","ports":[[443,443]]}]}}`,
		`{"egress":{"mode":"allowlist","rules":[{"cidr":"203.0.113.0/24","protocol":"tcp","ports":[[0,443]]}]}}`,
		`{"egress":{"mode":"allowlist","rules":[{"cidr":"203.0.113.0/24","protocol":"tcp","ports":[[444,443]]}]}}`,
		`{"egress":{"mode":"allowlist","rules":[{"cidr":"203.0.113.0/24","protocol":"tcp","ports":[[443,65536]]}]}}`,
		`{"egress":{"mode":"allowlist","rules":[{"cidr":"203.0.113.0/24","protocol":"tcp","ports":[[443,443,999]]}]}}`,
		`{"egress":{"mode":"allowlist","rules":[{"cidr":"203.0.113.0/24","protocol":"tcp","ports":[[443]]}]}}`,
		`{"egress":{"mode":"allowlist","rules":[{"cidr":"203.0.113.0/24","protocol":"tcp","ports":[[443.0,443]]}]}}`,
		`{"egress":{"mode":"allowlist","rules":[{"cidr":"203.0.113.0/24","protocol":"tcp","ports":[]}]}}`,
		`{"egress":{"mode":"allowlist","rules":[{"cidr":"203.0.113.0/24","protocol":"tcp","ports":[null]}]}}`,
		`{"egress":{"mode":"allowlist","rules":[{"cidr":"203.0.113.0/24","protocol":"tcp","ports":[[null,443]]}]}}`,
		`{"egress":{"mode":"allowlist","rules":[{"CIDR":"203.0.113.0/24","protocol":"tcp","ports":[[443,443]]}]}}`,
		`{"infrastructure":[]}`,
	} {
		t.Run(input, func(t *testing.T) {
			if _, err := DecodeRequest([]byte(input)); err == nil {
				t.Fatal("accepted invalid selectors")
			}
		})
	}
	if _, err := DecodeRequest([]byte("{\"network\":{\"allowOut\":[\"\xff\"]}}")); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	if _, err := DecodeRequest([]byte(strings.Repeat(" ", MaxJSONBytes) + "{}")); err == nil {
		t.Fatal("oversized request")
	}
}

func TestPrivateTrafficAssertionPreservesCapturedPolicy(t *testing.T) {
	for _, selectors := range []string{``, `,"allowOut":["198.18.47.2"]`, `,"allowOut":["198.18.47.2"],"denyOut":["198.18.47.0/24"]`} {
		with, err := DecodeRequest([]byte(`{"network":{"allowPublicTraffic":false` + selectors + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		without, err := DecodeRequest([]byte(`{"network":{` + strings.TrimPrefix(selectors, ",") + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		a, err := Resolve(ceiling(Allow), with)
		if err != nil {
			t.Fatal(err)
		}
		b, err := Resolve(ceiling(Allow), without)
		if err != nil {
			t.Fatal(err)
		}
		aj, _ := json.Marshal(a)
		bj, _ := json.Marshal(b)
		if string(aj) != string(bj) {
			t.Fatalf("private ingress assertion changed captured policy: %s != %s", aj, bj)
		}
	}
	for _, input := range []string{
		`{"network":{"allowPublicTraffic":null}}`,
		`{"network":{"allowPublicTraffic":0}}`,
		`{"network":{"allowPublicTraffic":"false"}}`,
		`{"network":{"AllowPublicTraffic":false}}`,
		`{"network":{"allowPublicTraffic":false,"allowPublicTraffic":false}}`,
		`{"network":{"allowPublicTraffic":false,"\u0061llowPublicTraffic":false}}`,
		`{"network":{"allowPublicTraffic":false},"egress":{"mode":"deny"}}`,
	} {
		if _, err := DecodeRequest([]byte(input)); err == nil {
			t.Fatalf("accepted ambiguous or unsupported assertion: %s", input)
		}
	}
}

func TestDeclarationBounds(t *testing.T) {
	destinations := make([]string, MaxRules+1)
	for i := range destinations {
		destinations[i] = fmt.Sprintf("192.0.2.%d", i%256)
	}
	raw, _ := json.Marshal(map[string]any{"network": map[string]any{"allowOut": destinations}})
	if _, err := DecodeRequest(raw); err == nil {
		t.Fatal("oversized array was deduplicated before rejection")
	}
	rules := make([]Rule, MaxRules+1)
	for i := range rules {
		rules[i] = rule("203.0.113.0/24", TCP, PortRange{443, 443})
	}
	raw, _ = json.Marshal(map[string]any{"egress": Selection{Mode: Allowlist, Rules: rules}})
	if _, err := DecodeRequest(raw); err == nil {
		t.Fatal("too many rules")
	}
	rules = rules[:1]
	rules[0].Ports = make([]PortRange, MaxPortRanges+1)
	for i := range rules[0].Ports {
		rules[0].Ports[i] = PortRange{443, 443}
	}
	raw, _ = json.Marshal(map[string]any{"egress": Selection{Mode: Allowlist, Rules: rules}})
	if _, err := DecodeRequest(raw); err == nil {
		t.Fatal("too many raw port ranges")
	}
	c := ceiling(Allow)
	c.Protected = make([]netip.Prefix, MaxRules+1)
	for i := range c.Protected {
		c.Protected[i] = netip.MustParsePrefix("192.0.2.0/24")
	}
	raw, _ = json.Marshal(c)
	if _, err := DecodeCeiling(raw); err == nil {
		t.Fatal("derived headroom leaked into operator declarations")
	}
	c.Protected = nil
	c.DNSServers = make([]netip.Addr, MaxResolvers+1)
	for i := range c.DNSServers {
		c.DNSServers[i] = netip.MustParseAddr("192.0.2.53")
	}
	raw, _ = json.Marshal(c)
	if _, err := DecodeCeiling(raw); err == nil {
		t.Fatal("too many resolvers")
	}
}

func TestCeilingDecoderCanonicalizesAndRejects(t *testing.T) {
	raw := []byte(`{"version":1,"mode":"allowlist","ipv6":{"enabled":false},"rules":[{"cidr":"203.0.113.128/24","protocol":"tcp","ports":[[444,445],[443,443],[443,443]]}],"dnsServers":["::ffff:192.0.2.53","192.0.2.53"]}`)
	c, err := DecodeCeiling(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.DNSServers) != 1 || c.DNSServers[0].String() != "192.0.2.53" || !same(c.Rules, []Rule{rule("203.0.113.0/24", TCP, PortRange{443, 445})}) {
		t.Fatalf("not canonical: %+v", c)
	}
	resolved(t, c, Request{Internet: new(true)})
	for _, raw := range []string{
		`{}`, `{"version":2,"mode":"deny"}`, `{"version":1,"mode":"unknown"}`,
		`{"version":1,"mode":"allow","version":1}`, `{"version":1,"mode":"allow","Mode":"deny"}`,
		`{"version":1,"mode":"allow","ipv6":null}`, `{"version":1,"mode":"allow","ipv6":{"enabled":null}}`,
		`{"version":1,"mode":"allow","ipv6":{"enabled":false,"Enabled":true}}`,
		`{"version":1,"mode":"allow","dnsServers":["resolver.example"]}`,
		`{"version":1,"mode":"allow","dnsServers":["fe80::1%tap0"]}`,
		`{"version":1,"mode":"allow","dnsServers":["2001:db8::53"]}`,
		`{"version":1,"mode":"allowlist","rules":[{"cidr":"2001:db8::/64","protocol":"tcp","ports":[[443,443]]}]}`,
		`{"version":1,"mode":"allow","protectedAllow":[{"cidr":"0.0.0.0/0","protocol":"tcp","ports":[[443,443]]}]}`,
	} {
		if _, err := DecodeCeiling([]byte(raw)); err == nil {
			t.Fatalf("invalid ceiling accepted: %s", raw)
		}
	}
}

func TestCapturedStrictCodec(t *testing.T) {
	c := resolved(t, ceiling(Allow), Request{})
	raw, _ := json.Marshal(c)
	bad := strings.Replace(string(raw), `"version":1`, `"version":1,"version":1`, 1)
	if _, err := DecodeCaptured([]byte(bad)); err == nil {
		t.Fatal("duplicate capture field")
	}
	bad = strings.Replace(string(raw), `"effective":null`, `"Effective":null`, 1)
	if _, err := DecodeCaptured([]byte(bad)); err == nil {
		t.Fatal("case folded capture field")
	}
	if _, err := DecodeCaptured([]byte(`{"version":1}`)); err == nil {
		t.Fatal("missing captured policy accepted")
	}
}

func TestCapturedCredentialGrantsStrictCodec(t *testing.T) {
	// A pre-H2 name-only capture with its original JSON identity.
	const legacy = `{"version":1,"protectionVersion":1,"compilerVersion":1,"request":{"egress":{"mode":"deny","credentialRoutes":["github"]}},"effective":null,"credentialRoutes":["github"],"dns":null,"infrastructure":null,"protectedAllow":null,"ipv6":false,"ceilingDigest":"1111111111111111111111111111111111111111111111111111111111111111","digest":"e10c544b0ea103b6a703e5dc5ec363da3079df27b84aefb8c7301f8d882bd09b"}`
	c, err := DecodeCaptured([]byte(legacy))
	if err != nil {
		t.Fatalf("legacy name-only capture became unreadable: %v", err)
	}
	raw, err := json.Marshal(c)
	if err != nil || string(raw) != legacy {
		t.Fatalf("legacy capture's encoding changed: %s, %v", raw, err)
	}

	c = resolved(t, ceiling(Deny), Request{Native: &Selection{Mode: Deny, CredentialRoutes: []string{"github", "logs"}}})
	want := []CredentialRouteGrant{{Name: "github", Origin: "https://api.github.test", SecretRef: "Repo-Token"}, {Name: "logs", Origin: "https://logs.example.test", Secretless: true}}
	bound, err := WithCredentialRouteGrants(c, want)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bound
	tampered.CredentialRouteGrants = append([]CredentialRouteGrant(nil), want...)
	tampered.CredentialRouteGrants[0].Origin = "https://different.example.test"
	raw, err = json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeCaptured(raw); err == nil {
		t.Error("accepted an edited origin under the old capture digest")
	}
	for name, mutate := range map[string]func(*Captured){
		"omitted binding": func(c *Captured) { c.CredentialRouteGrants = c.CredentialRouteGrants[:1] },
		"unexpected name": func(c *Captured) { c.CredentialRouteGrants[0].Name = "different" },
		"duplicate name":  func(c *Captured) { c.CredentialRouteGrants[1].Name = "github" },
		"out of order": func(c *Captured) {
			c.CredentialRouteGrants[0], c.CredentialRouteGrants[1] = c.CredentialRouteGrants[1], c.CredentialRouteGrants[0]
		},
		"noncanonical URL": func(c *Captured) { c.CredentialRouteGrants[0].Origin += ":443" },
		"incompatible ref": func(c *Captured) { c.CredentialRouteGrants[1].SecretRef = "repo-token" },
		"host file as ref": func(c *Captured) { c.CredentialRouteGrants[0].SecretRef = "/root/private-key" },
		"oversized ref":    func(c *Captured) { c.CredentialRouteGrants[0].SecretRef = strings.Repeat("a", MaxJSONBytes) },
	} {
		t.Run(name, func(t *testing.T) {
			c := bound
			c.CredentialRouteGrants = append([]CredentialRouteGrant(nil), want...)
			mutate(&c)
			// A valid hash alone does not authorize an invalid grant set.
			c.Digest = ""
			c.Digest = digest(c)
			encoded, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeCaptured(encoded); err == nil {
				t.Error("accepted invalid immutable grants")
			}
		})
	}

	raw, err = json.Marshal(bound)
	if err != nil {
		t.Fatal(err)
	}
	for _, grantName := range []string{
		`"Name":"github"`, `"name":"github","name":"github"`, `"name":"github","secretFile":"/host/key"`,
	} {
		wire := strings.Replace(string(raw), `"name":"github"`, grantName, 1)
		if _, err := DecodeCaptured([]byte(wire)); err == nil {
			t.Errorf("accepted unsupported or duplicate grant field: %s", grantName)
		}
	}
}

func FuzzDecodeRequest(f *testing.F) {
	for _, s := range []string{`{}`, `{"network":{"allowOut":["203.0.113.1","2001:db8::1"]}}`, `{"egress":{"mode":"deny"}}`, `{"network":{"allowOut":[],"allowOut":[]}}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := DecodeRequest([]byte(s))
		if err != nil {
			return
		}
		c := ceiling(Allow)
		c.IPv6.Enabled = true
		captured, err := Resolve(c, r)
		if err != nil {
			return
		}
		raw, err := json.Marshal(captured)
		if err != nil {
			t.Fatal(err)
		}
		again, err := DecodeCaptured(raw)
		if err != nil || !same(captured, again) {
			t.Fatalf("decode/resolve invariant: %v", err)
		}
	})
}
