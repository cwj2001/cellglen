package egressdns

import (
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestResolveSyntheticQueryWildcardHosts(t *testing.T) {
	gw := netip.MustParseAddr("172.30.0.1")
	hosts := map[string]netip.Addr{
		"api.openai.com":  gw,
		"*.anthropic.com": gw,
	}

	buildQuery := func(name string, qtype dnsmessage.Type) []byte {
		var msg dnsmessage.Message
		msg.Header.ID = 0x1234
		msg.Header.RecursionDesired = true
		msg.Questions = []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName(name),
			Type:  qtype,
			Class: dnsmessage.ClassINET,
		}}
		wire, err := msg.Pack()
		if err != nil {
			t.Fatalf("pack query %s: %v", name, err)
		}
		return wire
	}

	// Exact match succeeds.
	res, matched, err := ResolveSyntheticQuery(buildQuery("api.openai.com.", dnsmessage.TypeA), false, hosts, DefaultSyntheticTTL, false)
	if err != nil || !matched || res.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("exact match failed: matched=%v rcode=%v err=%v", matched, res.RCode, err)
	}

	// Subdomain of wildcard matches at any depth.
	for _, sub := range []string{"sub.anthropic.com.", "a.b.anthropic.com."} {
		res, matched, err = ResolveSyntheticQuery(buildQuery(sub, dnsmessage.TypeA), false, hosts, DefaultSyntheticTTL, false)
		if err != nil || !matched || res.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("wildcard match %s failed: matched=%v rcode=%v err=%v", sub, matched, res.RCode, err)
		}
		// AAAA returns NOERROR NODATA.
		res6, matched6, err6 := ResolveSyntheticQuery(buildQuery(sub, dnsmessage.TypeAAAA), false, hosts, DefaultSyntheticTTL, false)
		if err6 != nil || !matched6 || res6.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("wildcard AAAA %s failed: matched=%v rcode=%v err=%v", sub, matched6, res6.RCode, err6)
		}
	}

	// Apex of wildcard does NOT match (E2B spec: *.anthropic.com does not match anthropic.com).
	_, matched, err = ResolveSyntheticQuery(buildQuery("anthropic.com.", dnsmessage.TypeA), false, hosts, DefaultSyntheticTTL, false)
	if err != nil || matched {
		t.Fatalf("apex must not match wildcard: matched=%v err=%v", matched, err)
	}

	// Unrelated host returns matched=false when fallbackRefused=false, and REFUSED when true.
	_, matched, err = ResolveSyntheticQuery(buildQuery("example.org.", dnsmessage.TypeA), false, hosts, DefaultSyntheticTTL, false)
	if err != nil || matched {
		t.Fatalf("unrelated host should not match: matched=%v err=%v", matched, err)
	}
	resRef, matchedRef, _ := ResolveSyntheticQuery(buildQuery("example.org.", dnsmessage.TypeA), false, hosts, DefaultSyntheticTTL, true)
	if !matchedRef || resRef.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("fallbackRefused expected REFUSED, got matched=%v rcode=%v", matchedRef, resRef.RCode)
	}
}
